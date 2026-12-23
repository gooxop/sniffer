#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ловлю пакеты, разбираю заголовки, пишу pcap.

Запуск: python sniffer.py -i IFACE [опции] [фильтр]
Захват: Linux — AF_PACKET, Windows — Npcap. Разбор, фильтры и pcap — свои.
"""

from __future__ import annotations

import argparse
import ctypes
import ipaddress
import os
import re
import selectors
import signal
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple


# Беру максимум байт от одного пакета.
SNAPLEN = 262144
ETH_P_ALL = 0x0003
LINKTYPE_ETHERNET = 1


class CaptureError(RuntimeError):
    """Храню текст ошибки захвата; main его печатает."""


class CapturedPacket(NamedTuple):
    timestamp_ns: int  # храню время, наносекунды с 1970 года
    interface: str     # храню имя интерфейса из -i
    data: bytes        # храню байты кадра
    wire_len: int      # храню длину кадра в сети


# ===========================================================================
# 1. РАЗБОР ПАКЕТА
# ===========================================================================


@dataclass
class DecodedPacket:
    """Храню поля пакета для вывода и фильтров."""

    proto: str
    src: str
    dst: str
    info: str = ""
    layers: List[str] = field(default_factory=list)
    ip_version: Optional[int] = None
    ip_src: Any = None
    ip_dst: Any = None
    ip_proto: Optional[int] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None


# Беру буквы флагов TCP как в tcpdump; точка — это ACK.
_TCP_FLAG_CHARS = (
    (0x001, "F"), (0x002, "S"), (0x004, "R"), (0x008, "P"),
    (0x010, "."), (0x020, "U"), (0x040, "E"), (0x080, "W"), (0x100, "e"),
)


def tcp_flags_text(flags: int) -> str:
    """Собираю флаги TCP: [S], [S.] и т.п.; без флагов — [none]."""
    letters = "".join(char for bit, char in _TCP_FLAG_CHARS if flags & bit)
    return "[" + (letters or "none") + "]"


def _mac_text(raw: bytes) -> str:
    """Превращаю 6 байт MAC в 52:54:00:12:34:56."""
    return ":".join("{:02x}".format(byte) for byte in raw)


def _endpoint(address: Any, port: int) -> str:
    """Собираю адрес с портом: IPv4:port или [IPv6]:port."""
    if address.version == 6:
        return "[{}]:{}".format(address, port)
    return "{}:{}".format(address, port)


def _fallback_ip(
    version: int, proto: int, src: Any, dst: Any, layers: List[str]
) -> DecodedPacket:
    """Возвращаю IPv4(proto=N) или IPv6(nh=N), если TCP/UDP не разобран."""
    label = "IPv4(proto={})".format(proto) if version == 4 else "IPv6(nh={})".format(proto)
    return DecodedPacket(
        proto=label, src=str(src), dst=str(dst), layers=layers,
        ip_version=version, ip_src=src, ip_dst=dst, ip_proto=proto,
    )


def _decode_transport(
    segment: bytes, version: int, src: Any, dst: Any, proto: int, layers: List[str]
) -> Optional[DecodedPacket]:
    """Читаю TCP или UDP; возвращаю None, если байтов не хватает."""
    if proto == 6:
        if len(segment) < 20:
            return None
        sport, dport, seq, ack = struct.unpack_from("!HHII", segment, 0)
        # Вычисляю длину TCP-заголовка вместе с опциями.
        header_len = (segment[12] >> 4) * 4
        if header_len < 20 or header_len > len(segment):
            return None
        # Собираю 9 бит флагов TCP.
        flags = ((segment[12] & 0x01) << 8) | segment[13]
        window, checksum = struct.unpack_from("!HH", segment, 14)
        flags_text = tcp_flags_text(flags)
        line = (
            "TCP: sport={} dport={} seq={} ack={} flags={} win={} cksum=0x{:04x}"
        ).format(sport, dport, seq, ack, flags_text, window, checksum)
        return DecodedPacket(
            proto="TCP", src=_endpoint(src, sport), dst=_endpoint(dst, dport),
            info=flags_text, layers=layers + [line],
            ip_version=version, ip_src=src, ip_dst=dst, ip_proto=6,
            src_port=sport, dst_port=dport,
        )

    if proto == 17:
        if len(segment) < 8:
            return None
        sport, dport, length, checksum = struct.unpack_from("!HHHH", segment, 0)
        line = "UDP: sport={} dport={} len={} cksum=0x{:04x}".format(
            sport, dport, length, checksum
        )
        return DecodedPacket(
            proto="UDP", src=_endpoint(src, sport), dst=_endpoint(dst, dport),
            info="", layers=layers + [line],
            ip_version=version, ip_src=src, ip_dst=dst, ip_proto=17,
            src_port=sport, dst_port=dport,
        )

    return None


def _decode_ipv4(
    payload: bytes, ethernet_line: str, lower: DecodedPacket
) -> DecodedPacket:
    """Разбираю IPv4 внутри Ethernet-кадра."""
    if len(payload) < 20:
        return lower
    (first, _tos, total_len, ident, flags_offset, ttl, proto,
     checksum, src_raw, dst_raw) = struct.unpack_from("!BBHHHBBH4s4s", payload, 0)
    version = first >> 4
    ihl = first & 0x0F
    header_len = ihl * 4
    # Проверяю версию 4 и длину заголовка.
    if version != 4 or ihl < 5 or header_len > len(payload):
        return lower
    src = ipaddress.IPv4Address(src_raw)
    dst = ipaddress.IPv4Address(dst_raw)
    flags = flags_offset & 0xE000
    names = []
    if flags & 0x8000:  # проверяю RF — резервный флаг
        names.append("RF")
    if flags & 0x4000:  # проверяю DF — не фрагментировать
        names.append("DF")
    if flags & 0x2000:  # проверяю MF — есть ещё фрагменты
        names.append("MF")
    frag = flags_offset & 0x1FFF  # вытаскиваю смещение фрагмента (блоки по 8 байт)
    line = (
        "IPv4: src={} dst={} ttl={} proto={} len={} id=0x{:04x} "
        "flags={} frag={} cksum=0x{:04x}"
    ).format(src, dst, ttl, proto, total_len, ident, "+".join(names) or "none",
             frag, checksum)
    layers = [ethernet_line, line]
    fallback = _fallback_ip(4, proto, src, dst, layers)

    # Проверяю первый кусок пакета.
    # Проверяю, что total_len не меньше длины заголовка.
    if frag != 0 or total_len < header_len:
        return fallback

    # Беру данные только до total_len: дальше нули для длины кадра.
    end = min(len(payload), total_len)
    # Отрезаю IPv4-заголовок; header_len уже с опциями.
    segment = payload[header_len:end]
    decoded = _decode_transport(segment, 4, src, dst, proto, layers)
    return decoded if decoded is not None else fallback


def _decode_ipv6(
    payload: bytes, ethernet_line: str, lower: DecodedPacket
) -> DecodedPacket:
    """Разбираю IPv6; дополнительные заголовки пропускаю."""
    if len(payload) < 40:
        return lower
    first, payload_len, next_header, hop_limit = struct.unpack_from("!IHBB", payload, 0)
    if first >> 28 != 6:
        return lower
    # Вытаскиваю flow label из последних 20 бит.
    flow_label = first & 0xFFFFF
    src = ipaddress.IPv6Address(payload[8:24])
    dst = ipaddress.IPv6Address(payload[24:40])
    line = (
        "IPv6: src={} dst={} hop_limit={} next_header={} "
        "payload_len={} flow_label=0x{:05x}"
    ).format(src, dst, hop_limit, next_header, payload_len, flow_label)
    layers = [ethernet_line, line]
    fallback = _fallback_ip(6, next_header, src, dst, layers)

    # Беру данные после заголовка; если payload_len=0 — до конца кадра.
    end = len(payload) if payload_len == 0 else min(len(payload), 40 + payload_len)
    segment = payload[40:end]
    decoded = _decode_transport(segment, 6, src, dst, next_header, layers)
    return decoded if decoded is not None else fallback


def decode_frame(frame: bytes) -> DecodedPacket:
    """Разбираю Ethernet-кадр; на плохих данных не падаю."""
    if len(frame) < 14:
        dst = _mac_text(frame[0:6]) if len(frame) >= 6 else "?"
        src = _mac_text(frame[6:12]) if len(frame) >= 12 else "?"
        return DecodedPacket(proto="ETH(truncated)", src=src, dst=dst)

    dst_mac = _mac_text(frame[0:6])   # вытаскиваю MAC-адрес получателя
    src_mac = _mac_text(frame[6:12])  # вытаскиваю MAC-адрес отправителя
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    ethernet_line = "Ethernet: src={} dst={} type=0x{:04x}".format(
        src_mac, dst_mac, ethertype
    )
    payload = frame[14:]
    lower = DecodedPacket(
        proto="ETH(type=0x{:04x})".format(ethertype), src=src_mac, dst=dst_mac,
        layers=[ethernet_line],
    )
    if ethertype == 0x0800:  # проверяю IPv4
        return _decode_ipv4(payload, ethernet_line, lower)
    if ethertype == 0x86DD:  # проверяю IPv6
        return _decode_ipv6(payload, ethernet_line, lower)
    return lower  # оставляю только Ethernet для ARP, VLAN и незнакомого


def format_timestamp(timestamp_ns: int) -> str:
    """Перевожу время в местное ЧЧ:ММ:СС.микросекунды."""
    seconds, nanoseconds = divmod(int(timestamp_ns), 1_000_000_000)
    return "{}.{:06d}".format(
        time.strftime("%H:%M:%S", time.localtime(seconds)), nanoseconds // 1000
    )


def hexdump_lines(frame: bytes) -> List[str]:
    """Делаю hex-дамп кадра: смещение, 16 байт, ASCII."""
    result = []
    for offset in range(0, len(frame), 16):
        chunk = frame[offset:offset + 16]
        hex_part = " ".join("{:02x}".format(byte) for byte in chunk)
        ascii_part = "".join(
            chr(byte) if 0x20 <= byte <= 0x7E else "." for byte in chunk
        )
        # Добиваю hex пробелами, чтобы ASCII был в одном столбце.
        result.append("{:04x}  {:<47}  {}".format(offset, hex_part, ascii_part))
    return result


def format_packet(
    interface: str, timestamp_ns: int, frame: bytes, decoded: DecodedPacket,
    verbose: bool = False, show_hex: bool = False, wire_len: Optional[int] = None,
) -> str:
    """Собираю текст одного пакета для вывода."""
    length = len(frame) if wire_len is None else int(wire_len)
    summary = "{} {} {} {} > {} {}".format(
        format_timestamp(timestamp_ns), interface, decoded.proto,
        decoded.src, decoded.dst, length,
    )
    if decoded.info:
        summary += " " + decoded.info
    lines = [summary]
    if verbose:
        lines.extend("    " + layer for layer in decoded.layers)
    if show_hex:
        lines.extend(hexdump_lines(frame))
    return "\n".join(lines) + "\n"


# ===========================================================================
# 2. ФИЛЬТРЫ
# ===========================================================================
# Собираю фильтр в дерево условий. Например, "tcp and port 80" —
# это ("and", ("proto", "tcp"), ("port", None, 80)).
# Ставлю None в host/net/port для «отправитель или получатель».


class FilterError(ValueError):
    """Сообщаю об ошибке в тексте фильтра."""


_KEYWORDS = {"tcp", "udp", "ip", "ip6", "src", "dst", "host", "net", "port",
             "and", "or", "not"}
_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def parse_filter(text: str) -> Optional[Tuple]:
    """Разбираю EXPRESSION в дерево условий; пустая строка — без фильтра."""
    tokens = _TOKEN_RE.findall(text)
    if not tokens:
        return None
    if len(tokens) > 300:  # защищаюсь от слишком длинного выражения
        raise FilterError("слишком длинное выражение")
    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos].lower() if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return tokens[pos - 1].lower()

    def fail(message: str) -> None:
        where = "в конце выражения" if pos >= len(tokens) else "у токена {!r}".format(tokens[pos])
        raise FilterError("{}; {}".format(message, where))

    def primary() -> Tuple:
        """Разбираю одно условие: протокол или host/net/port."""
        word = peek()
        if word == "(":
            take()
            if peek() == ")":
                fail("пустые скобки")
            node = parse_or()
            if peek() != ")":
                fail("ожидалась закрывающая ')'")
            take()
            return node
        if word in ("tcp", "udp", "ip", "ip6"):
            take()
            return ("proto", word)

        qualifier = None
        if word in ("src", "dst"):
            qualifier = take()
            word = peek()
        if word not in ("host", "net", "port"):
            if qualifier is not None:
                fail("после {} нужен host, net или port".format(qualifier))
            fail("неизвестное слово {!r}".format(word))
        kind = take()
        argument = peek()
        if argument is None or argument in ("(", ")") or argument in _KEYWORDS:
            fail("после {} нужен аргумент".format(kind))
        raw_argument = tokens[pos]
        take()

        if kind == "host":
            try:
                # Отбрасываю %eth0: в пакете этой части нет.
                value: Any = ipaddress.ip_address(raw_argument.split("%", 1)[0])
            except ValueError:
                raise FilterError("некорректный IP-адрес {!r}".format(raw_argument))
            return ("host", qualifier, value)
        if kind == "net":
            if "/" not in raw_argument:
                raise FilterError("для net нужна маска ADDR/LEN: {!r}".format(raw_argument))
            try:
                value = ipaddress.ip_network(raw_argument, strict=False)
            except ValueError:
                raise FilterError("некорректная сеть {!r}".format(raw_argument))
            return ("net", qualifier, value)
        try:
            value = int(raw_argument, 10)
        except ValueError:
            raise FilterError("некорректный порт {!r}".format(raw_argument))
        if not 0 <= value <= 65535:
            raise FilterError("порт {} вне диапазона 0..65535".format(value))
        return ("port", qualifier, value)

    def parse_not() -> Tuple:
        if peek() == "not":
            take()
            return ("not", parse_not())
        return primary()

    def parse_and() -> Tuple:
        node = parse_not()
        while peek() == "and":
            take()
            node = ("and", node, parse_not())
        return node

    def parse_or() -> Tuple:
        node = parse_and()
        while peek() == "or":
            take()
            node = ("or", node, parse_and())
        return node

    try:
        tree = parse_or()
    except RecursionError:
        raise FilterError("слишком глубокая вложенность выражения")
    if pos != len(tokens):
        fail("лишний токен")
    return tree


def _address_match(packet: DecodedPacket, qualifier: Optional[str],
                   value: Any, network: bool) -> bool:
    """Проверяю адрес отправителя или получателя."""
    addresses = []
    if qualifier in (None, "src"):
        addresses.append(packet.ip_src)
    if qualifier in (None, "dst"):
        addresses.append(packet.ip_dst)
    for address in addresses:
        if address is None or address.version != value.version:
            continue
        # Сравниваю host через ==, net — через in.
        if network and address in value:
            return True
        if not network and address == value:
            return True
    return False


def matches_filter(node: Optional[Tuple], packet: DecodedPacket) -> bool:
    """Проверяю, подходит ли пакет под фильтр."""
    if node is None:
        return True
    kind = node[0]
    if kind == "and":
        return matches_filter(node[1], packet) and matches_filter(node[2], packet)
    if kind == "or":
        return matches_filter(node[1], packet) or matches_filter(node[2], packet)
    if kind == "not":
        return not matches_filter(node[1], packet)
    if kind == "proto":
        return {
            "tcp": packet.ip_proto == 6, "udp": packet.ip_proto == 17,
            "ip": packet.ip_version == 4, "ip6": packet.ip_version == 6,
        }[node[1]]
    qualifier, value = node[1], node[2]
    if kind == "port":
        ports = []
        if qualifier in (None, "src"):
            ports.append(packet.src_port)
        if qualifier in (None, "dst"):
            ports.append(packet.dst_port)
        # Проверяю, есть ли такой порт; у ICMP портов нет.
        return value in ports
    return _address_match(packet, qualifier, value, kind == "net")


# ===========================================================================
# 3. ЗАПИСЬ КЛАССИЧЕСКОГО PCAP
# ===========================================================================


class PcapWriter:
    """Пишу классический pcap сам.

    24 байта заголовка файла, затем для каждого кадра 16 байт записи и его байты.
    """

    FILE_HEADER = struct.pack(
        "<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, LINKTYPE_ETHERNET
    )
    # Храню секунды, микросекунды, длины в файле и в сети.
    RECORD_HEADER = struct.Struct("<IIII")

    def __init__(self, path: str) -> None:
        self._file = open(path, "wb")
        self._file.write(self.FILE_HEADER)
        self._file.flush()

    def write_packet(self, timestamp_ns: int, frame: bytes, wire_len: Optional[int] = None) -> None:
        """Дописываю один кадр в файл."""
        seconds, nanoseconds = divmod(int(timestamp_ns), 1_000_000_000)
        usec = nanoseconds // 1000  # перевожу наносекунды в микросекунды для pcap
        self._file.write(self.RECORD_HEADER.pack(
            seconds, usec, len(frame), len(frame) if wire_len is None else int(wire_len)
        ))
        self._file.write(frame)
        # Сразу сохраняю на диск, чтобы Ctrl+C ничего не потерял.
        self._file.flush()

    def close(self) -> None:
        if self._file is not None:
            self._file.flush()
            self._file.close()
            self._file = None


# ===========================================================================
# 4. ЗАХВАТ НА LINUX: RAW-СОКЕТ AF_PACKET
# ===========================================================================


class LinuxCapture:
    """Получаю Ethernet-кадры через сокет Linux."""

    _SOL_PACKET = 263             # номер настройки сокета в Linux
    _PACKET_ADD_MEMBERSHIP = 1    # добавить интерфейс в группу
    _PACKET_MR_PROMISC = 1        # режим «ловить чужие кадры»
    _PACKET_IGNORE_OUTGOING = 23  # не присылать исходящие копии (loopback)
    _PACKET_OUTGOING = 4          # тип «исходящий пакет»
    _SO_TIMESTAMPNS = 35          # время пакета от ядра

    def __init__(self, interfaces: Sequence[str]) -> None:
        self._selector = selectors.DefaultSelector()
        self._sockets: List[socket.socket] = []
        self._closed = False
        try:
            for name in dict.fromkeys(interfaces):  # убираю повторы -i
                self._open(name)
        except Exception:
            self.close()
            raise

    def _open(self, name: str) -> None:
        """Открываю сокет на одном интерфейсе."""
        try:
            index = socket.if_nametoindex(name)
        except OSError:
            raise CaptureError("интерфейс не найден: {!r} (список: ip link)".format(name))

        # Проверяю тип: нужен Ethernet (1) или loopback (772).
        hardware_type = None
        try:
            with open("/sys/class/net/{}/type".format(name), encoding="ascii") as stream:
                hardware_type = int(stream.read().strip())
        except (OSError, ValueError):
            pass
        if hardware_type is not None and hardware_type not in (1, 772):
            raise CaptureError(
                "интерфейс {!r} не Ethernet и не loopback (ARPHRD-тип {})"
                .format(name, hardware_type)
            )

        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        except PermissionError:
            raise CaptureError("недостаточно прав: нужны root или CAP_NET_RAW")
        except OSError as exc:
            raise CaptureError("не удалось открыть AF_PACKET: {}".format(exc))
        try:
            sock.bind((name, 0))
            sock.setblocking(False)
            try:
                # Прошу карту ловить чужие пакеты.
                membership = struct.pack("=IHH8s", index, self._PACKET_MR_PROMISC, 0, b"")
                sock.setsockopt(self._SOL_PACKET, self._PACKET_ADD_MEMBERSHIP, membership)
            except OSError:
                pass  # пропускаю: настройка необязательная

            is_loopback = hardware_type == 772 or name == "lo"
            if is_loopback:
                # Прошу не присылать вторую копию пакета на loopback.
                try:
                    sock.setsockopt(self._SOL_PACKET, self._PACKET_IGNORE_OUTGOING, 1)
                except OSError:
                    pass  # на старом ядре пропущу копию при чтении
            try:
                sock.setsockopt(socket.SOL_SOCKET, self._SO_TIMESTAMPNS, 1)
            except OSError:
                pass  # если не вышло, возьму время после приёма
            self._selector.register(sock, selectors.EVENT_READ, (name, is_loopback))
            self._sockets.append(sock)
        except OSError as exc:
            sock.close()
            raise CaptureError("не удалось настроить захват на {!r}: {}".format(name, exc))

    @classmethod
    def _time_from_ancdata(cls, ancdata: Sequence[Tuple[int, int, bytes]]) -> int:
        """Беру время из данных ядра; если нет — текущее."""
        for level, kind, data in ancdata:
            if level == socket.SOL_SOCKET and kind == cls._SO_TIMESTAMPNS and len(data) >= 16:
                seconds, nanoseconds = struct.unpack_from("@ll", data)
                if 0 <= nanoseconds < 1_000_000_000:
                    return seconds * 1_000_000_000 + nanoseconds
        return time.time_ns()

    def packets(self, stop_event: threading.Event) -> Iterator[CapturedPacket]:
        """Отдаю пакеты, пока stop_event не установлен."""
        try:
            while not stop_event.is_set():
                # Жду пакет не дольше 0.1 с, чтобы заметить Ctrl+C.
                for key, _events in self._selector.select(timeout=0.1):
                    name, is_loopback = key.data
                    sock = key.fileobj
                    try:
                        data, ancdata, _flags, address = sock.recvmsg(
                            SNAPLEN, socket.CMSG_SPACE(16)
                        )
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError as exc:
                        if self._closed:
                            return
                        raise CaptureError("ошибка чтения с {!r}: {}".format(name, exc))

                    # Пропускаю исходящую копию, если старое ядро её не отключило.
                    if is_loopback and len(address) >= 3 and address[2] == self._PACKET_OUTGOING:
                        continue
                    if not data:
                        continue
                    timestamp_ns = self._time_from_ancdata(ancdata)
                    yield CapturedPacket(timestamp_ns, name, data, len(data))
                    if stop_event.is_set():
                        return
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._selector.close()
        except Exception:
            pass
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()


# ===========================================================================
# 5. ЗАХВАТ НА WINDOWS: NPcap / wpcap.dll
# ===========================================================================
# Работаю в Windows: AF_PACKET нет, вызываю wpcap.dll (Npcap) через ctypes.
# Npcap отдаёт только кадры и время.
# Фильтры, разбор и pcap пишу сам; pcap_compile и pcap_dump не использую.


class _PcapTimeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapHeader(ctypes.Structure):
    _fields_ = [("ts", _PcapTimeval), ("caplen", ctypes.c_uint32),
                ("length", ctypes.c_uint32)]


class _PcapIf(ctypes.Structure):
    pass  # описываю поля ниже: next ссылается на такую же структуру


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)), ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p), ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]


def _text(value: Optional[bytes]) -> str:
    """Превращаю байты из Npcap в строку."""
    if not value:
        return ""
    for encoding in ("utf-8", "mbcs", "latin-1"):
        try:
            return value.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return value.decode("utf-8", "replace")


class _Npcap:
    """Загружаю wpcap.dll и описываю нужные функции."""

    def __init__(self) -> None:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        candidates = [os.path.join(root, "System32", "Npcap", "wpcap.dll"), "wpcap.dll"]
        self.dll = None
        # Добавляю папку Npcap в поиск DLL (там ещё Packet.dll).
        self._dll_dirs = []
        for path in candidates:
            try:
                directory = os.path.dirname(path)
                if directory and os.path.isfile(path) and hasattr(os, "add_dll_directory"):
                    self._dll_dirs.append(os.add_dll_directory(directory))
                self.dll = ctypes.WinDLL(path)
                break
            except OSError:
                continue
        if self.dll is None:
            raise CaptureError(
                "не найден wpcap.dll. Установите Npcap (режим WinPcap API-compatible) "
                "или запустите сниффер на Linux."
            )
        self._declare()

    def _declare(self) -> None:
        """Задаю ctypes типы аргументов и результата."""
        dll = self.dll
        void_p = ctypes.c_void_p
        char_p = ctypes.c_char_p
        ptr = ctypes.POINTER

        def declare(name: str, argtypes: list, result: Any) -> Any:
            function = getattr(dll, name)
            function.argtypes = argtypes
            function.restype = result
            return function

        self.findalldevs = declare(
            "pcap_findalldevs", [ptr(ptr(_PcapIf)), char_p], ctypes.c_int
        )
        self.freealldevs = declare("pcap_freealldevs", [ptr(_PcapIf)], None)
        self.create = declare("pcap_create", [char_p, char_p], void_p)
        self.set_snaplen = declare("pcap_set_snaplen", [void_p, ctypes.c_int], ctypes.c_int)
        self.set_promisc = declare("pcap_set_promisc", [void_p, ctypes.c_int], ctypes.c_int)
        self.set_timeout = declare("pcap_set_timeout", [void_p, ctypes.c_int], ctypes.c_int)
        self.activate = declare("pcap_activate", [void_p], ctypes.c_int)
        self.datalink = declare("pcap_datalink", [void_p], ctypes.c_int)
        self.setnonblock = declare("pcap_setnonblock", [void_p, ctypes.c_int, char_p], ctypes.c_int)
        self.next_ex = declare(
            "pcap_next_ex", [void_p, ptr(ptr(_PcapHeader)), ptr(ptr(ctypes.c_ubyte))], ctypes.c_int
        )
        self.geterr = declare("pcap_geterr", [void_p], char_p)
        self.close_handle = declare("pcap_close", [void_p], None)

        # Включаю быструю выдачу пакетов, если Npcap умеет.
        self.set_immediate = None
        if hasattr(dll, "pcap_set_immediate_mode"):
            self.set_immediate = declare(
                "pcap_set_immediate_mode", [void_p, ctypes.c_int], ctypes.c_int
            )

    def error(self, handle: Any) -> str:
        """Возвращаю текст последней ошибки Npcap."""
        message = _text(self.geterr(handle))
        return message or "ошибка libpcap"


_NPCAP: Optional[_Npcap] = None


def _npcap() -> _Npcap:
    global _NPCAP
    if _NPCAP is None:
        _NPCAP = _Npcap()
    return _NPCAP


def _windows_devices(api: _Npcap) -> List[Tuple[bytes, str, str]]:
    """Получаю список адаптеров: (техническое имя, имя, описание)."""
    devices: List[Tuple[bytes, str, str]] = []
    alldevs = ctypes.POINTER(_PcapIf)()
    errbuf = ctypes.create_string_buffer(256)
    if api.findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        raise CaptureError("pcap_findalldevs: {}".format(_text(errbuf.value)))
    try:
        node = alldevs
        while node:
            item = node.contents
            if item.name:
                name = _text(item.name)
                devices.append((item.name, name, _text(item.description)))
            node = item.next
    finally:
        api.freealldevs(alldevs)
    return devices


def _windows_label(name: str, description: str) -> str:
    """Делаю имя для столбца IFACE, без пробелов."""
    return "_".join((description or name.rsplit("\\", 1)[-1]).split())


def _find_windows_device(api: _Npcap, wanted: str) -> Tuple[bytes, str, str]:
    """Ищу адаптер по имени/описанию или его части."""
    key = wanted.strip().casefold()
    if not key:
        raise CaptureError("пустое имя интерфейса")
    exact: List[Tuple[bytes, str, str]] = []
    partial: List[Tuple[bytes, str, str]] = []
    for device in _windows_devices(api):
        _raw, name, description = device
        tail = name.rsplit("\\", 1)[-1]
        aliases = [name, description, tail, tail[4:] if tail.upper().startswith("NPF_") else ""]
        if any(alias and alias.casefold() == key for alias in aliases):
            exact.append(device)
        elif any(alias and key in alias.casefold() for alias in aliases):
            partial.append(device)
    matches = exact or partial
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise CaptureError(
            "неоднозначное имя {!r}; подходят: {}".format(
                wanted, ", ".join(_windows_label(d[1], d[2]) for d in matches)
            )
        )
    raise CaptureError(
        "интерфейс не найден: {!r}; список: python sniffer.py --list-interfaces".format(wanted)
    )


def _open_npcap(api: _Npcap, raw_name: bytes, label: str) -> Any:
    """Открываю один адаптер через Npcap."""
    errbuf = ctypes.create_string_buffer(256)
    handle = api.create(raw_name, errbuf)
    if not handle:
        raise CaptureError("pcap_create({}): {}".format(label, _text(errbuf.value)))
    try:
        # Задаю snaplen (сколько байт хранить) и promisc (ловить чужие пакеты).
        for step, value in (
            (api.set_snaplen, SNAPLEN), (api.set_promisc, 1), (api.set_timeout, 100),
        ):
            if step(handle, value) != 0:
                raise CaptureError("настройка {!r}: {}".format(label, api.error(handle)))
        if api.set_immediate is not None and api.set_immediate(handle, 1) != 0:
            raise CaptureError("immediate mode {!r}: {}".format(label, api.error(handle)))
        # Проверяю activate: отрицательное число — ошибка.
        if api.activate(handle) < 0:
            raise CaptureError("не удалось открыть {!r}: {}".format(label, api.error(handle)))
        # Проверяю тип Ethernet: loopback Npcap не подходит.
        if api.datalink(handle) != LINKTYPE_ETHERNET:
            raise CaptureError(
                "{!r}: тип канального уровня DLT={}, нужен Ethernet (1); "
                "выберите Ethernet/Wi-Fi-адаптер".format(label, api.datalink(handle))
            )
        # Включаю чтение без ожидания: next_ex вернёт 0, если пакетов нет.
        if api.setnonblock(handle, 1, errbuf) != 0:
            raise CaptureError("pcap_setnonblock({}): {}".format(label, _text(errbuf.value)))
        return handle
    except Exception:
        api.close_handle(handle)
        raise


class _WindowsCapture:
    """Храню один или несколько адаптеров Npcap."""

    def __init__(self, interfaces: Sequence[str]) -> None:
        self._api = _npcap()
        self._entries: List[Tuple[Any, str]] = []
        self._closed = False
        try:
            seen: Set[bytes] = set()
            for wanted in interfaces:
                raw_name, name, description = _find_windows_device(self._api, wanted)
                if raw_name in seen:
                    continue
                seen.add(raw_name)
                label = _windows_label(name, description)
                self._entries.append((_open_npcap(self._api, raw_name, label), label))
        except Exception:
            self.close()
            raise

    def packets(self, stop_event: threading.Event) -> Iterator[CapturedPacket]:
        """Читаю пакеты по очереди из всех адаптеров."""
        try:
            while not stop_event.is_set():
                got_any = False
                for handle, label in self._entries:
                    while not stop_event.is_set():
                        header_ptr = ctypes.POINTER(_PcapHeader)()
                        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
                        code = self._api.next_ex(handle, ctypes.byref(header_ptr), ctypes.byref(data_ptr))
                        if code == 0:
                            break  # сейчас пакетов нет — проверяю другой адаптер
                        if code == -2:
                            break  # не считаю конец потока ошибкой — жду дальше
                        if code < 0:
                            if self._closed:
                                return
                            raise CaptureError("ошибка чтения с {!r}: {}".format(label, self._api.error(handle)))
                        got_any = True
                        header = header_ptr.contents
                        caplen = int(header.caplen)
                        wire_len = int(header.length)
                        data = ctypes.string_at(data_ptr, caplen) if caplen else b""
                        timestamp_ns = (
                            int(header.ts.tv_sec) * 1_000_000_000
                            + int(header.ts.tv_usec) * 1000
                        )
                        yield CapturedPacket(timestamp_ns, label, data, wire_len)
                if not got_any:
                    # Жду немного; stop_event разбудит сразу.
                    stop_event.wait(0.01)
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for handle, _label in self._entries:
            try:
                self._api.close_handle(handle)
            except Exception:
                pass
        self._entries.clear()


# ===========================================================================
# 6. ВЫБОР ЗАХВАТА
# ===========================================================================


def create_capture(interfaces: Sequence[str]) -> Any:
    """Открываю захват: Linux — AF_PACKET, Windows — Npcap."""
    if not interfaces:
        raise CaptureError("не указан интерфейс: -i IFACE")
    if sys.platform.startswith("linux"):
        return LinuxCapture(interfaces)
    if sys.platform == "win32":
        return _WindowsCapture(interfaces)
    raise CaptureError(
        "захват поддерживается на Linux (AF_PACKET) и Windows (Npcap), "
        "а не на {!r}".format(sys.platform)
    )


def list_interfaces() -> List[Tuple[str, str]]:
    """Собираю список для --list-interfaces: (что вводить в -i, пояснение)."""
    if sys.platform.startswith("linux"):
        try:
            return [(name, "") for _index, name in socket.if_nameindex()]
        except OSError as exc:
            raise CaptureError("не удалось получить список интерфейсов: {}".format(exc))
    if sys.platform == "win32":
        api = _npcap()
        result = []
        for _raw, name, description in _windows_devices(api):
            label = description or name.rsplit("\\", 1)[-1]
            result.append((label, "" if label == name else name))
        return result
    raise CaptureError("список интерфейсов не поддерживается на {!r}".format(sys.platform))


# ===========================================================================
# 7. КОМАНДНАЯ СТРОКА И ГЛАВНЫЙ ЦИКЛ
# ===========================================================================


def _positive_int(value: str) -> int:
    """Проверяю -c N: целое число больше нуля."""
    try:
        number = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("ожидалось целое число, получено {!r}".format(value))
    if number <= 0:
        raise argparse.ArgumentTypeError("N должно быть больше нуля")
    return number


def _port_number(value: str) -> int:
    """Проверяю --port PORT: целое 0..65535."""
    try:
        number = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("ожидалось целое число, получено {!r}".format(value))
    if not 0 <= number <= 65535:
        raise argparse.ArgumentTypeError("порт должен быть в диапазоне 0..65535")
    return number


def _ip_argument(value: str) -> Any:
    """Проверяю --host IP: IPv4 или IPv6 (часть %eth0 отбрасываю)."""
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        raise argparse.ArgumentTypeError("некорректный IP-адрес {!r}".format(value))


def build_parser() -> argparse.ArgumentParser:
    """Описываю опции командной строки."""
    parser = argparse.ArgumentParser(
        prog="sniffer",
        usage="%(prog)s [OPTIONS] -i IFACE [EXPRESSION]",
        description="Сниффер: Ethernet/IPv4/IPv6/TCP/UDP, вывод в реальном времени, pcap.",
        epilog=(
            "примеры:\n"
            "  sniffer -i eth0\n"
            "  sniffer -i eth0 -v -x --proto tcp --port 443\n"
            "  sniffer -i eth0 -w dump.pcap -c 1000\n"
            "  sniffer -i eth0 -i wlan0 'tcp and (port 80 or port 443) and not host 10.0.0.1'\n\n"
            "EXPRESSION: tcp|udp|ip|ip6, [src|dst] host ADDR, [src|dst] net ADDR/LEN,\n"
            "[src|dst] port PORT, and|or|not и скобки. Приоритет: not > and > or.\n"
            "--proto/--host/--port и EXPRESSION объединяются по И."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,  # не разрешаю сокращать --host до --hos
    )
    parser.add_argument("-i", dest="interfaces", action="append", metavar="IFACE",
                        help="интерфейс; можно повторять (обязательно, кроме --list-interfaces)")
    parser.add_argument("-w", dest="write", metavar="FILE",
                        help="записывать подходящие пакеты в классический pcap")
    parser.add_argument("-c", dest="count", type=_positive_int, metavar="N",
                        help="остановиться после N подходящих пакетов (по умолчанию до Ctrl+C)")
    parser.add_argument("-v", dest="verbose", action="store_true",
                        help="показывать поля всех разобранных заголовков")
    parser.add_argument("-x", dest="show_hex", action="store_true",
                        help="показывать hex-дамп всего кадра")
    parser.add_argument("--proto", dest="proto", type=str.lower, choices=("tcp", "udp"),
                        help="только TCP или только UDP")
    parser.add_argument("--host", dest="host", type=_ip_argument, metavar="IP",
                        help="IP отправителя или получателя")
    parser.add_argument("--port", dest="port", type=_port_number, metavar="PORT",
                        help="любой из портов TCP/UDP")
    parser.add_argument("--list-interfaces", action="store_true",
                        help="показать доступные интерфейсы и выйти")
    parser.add_argument("expression", nargs="*", metavar="EXPRESSION",
                        help="фильтр в стиле tcpdump (в кавычках)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Разбираю аргументы, ловлю пакеты, печатаю и пишу pcap."""
    parser = build_parser()
    # Разрешаю опции и до, и после EXPRESSION.
    args = parser.parse_intermixed_args(argv)

    if args.list_interfaces:
        try:
            for label, detail in list_interfaces():
                print(label)
                if detail:
                    print("    устройство: {}".format(detail))
        except CaptureError as exc:
            print("sniffer: {}".format(exc), file=sys.stderr)
            return 1
        return 0

    if not args.interfaces:
        parser.error("необходимо указать хотя бы один интерфейс: -i IFACE")
    if any(not name.strip() for name in args.interfaces):
        parser.error("пустое имя интерфейса")
    expression_text = " ".join(args.expression).strip()
    try:
        tree = parse_filter(expression_text) if expression_text else None
    except FilterError as exc:
        parser.error("ошибка в выражении фильтра: {}".format(exc))

    # Добавляю --proto/--host/--port к EXPRESSION через and.
    conditions: List[Tuple] = []
    if args.proto is not None:
        conditions.append(("proto", args.proto))
    if args.host is not None:
        conditions.append(("host", None, args.host))  # ставлю None — любое направление
    if args.port is not None:
        conditions.append(("port", None, args.port))
    if tree is not None:
        conditions.append(tree)
    expr = None
    for condition in conditions:
        expr = condition if expr is None else ("and", expr, condition)

    stop_event = threading.Event()
    previous_handlers: Dict[int, Any] = {}
    capture = None
    writer = None
    code = 0

    def request_stop(_signum: int, _frame: Any) -> None:
        # Ctrl+C ставит флаг; текущий пакет успею записать.
        stop_event.set()

    try:
        for signal_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            signum = getattr(signal, signal_name, None)
            if signum is None:
                continue
            try:
                previous_handlers[signum] = signal.getsignal(signum)
                signal.signal(signum, request_stop)
            except (ValueError, OSError):
                previous_handlers.pop(signum, None)

        capture = create_capture(args.interfaces)
        if args.write is not None:
            writer = PcapWriter(args.write)

        accepted = 0
        packets = capture.packets(stop_event)
        try:
            for captured in packets:
                decoded = decode_frame(captured.data)
                if not matches_filter(expr, decoded):
                    continue
                if writer is not None:
                    # Сначала пишу pcap, потом печатаю.
                    writer.write_packet(captured.timestamp_ns, captured.data, captured.wire_len)
                sys.stdout.write(format_packet(
                    captured.interface, captured.timestamp_ns, captured.data, decoded,
                    verbose=bool(args.verbose), show_hex=bool(args.show_hex),
                    wire_len=captured.wire_len,
                ))
                sys.stdout.flush()  # сразу показываю строку на экране
                accepted += 1
                if args.count is not None and accepted >= args.count:
                    break
        finally:
            packets.close()
    except KeyboardInterrupt:
        pass  # Ctrl+C до старта — нормальное завершение
    except (CaptureError, OSError) as exc:
        print("sniffer: {}".format(exc), file=sys.stderr)
        code = 1
    finally:
        if capture is not None:
            try:
                capture.close()
            except Exception:
                pass
        if writer is not None:
            try:
                writer.close()
            except OSError as exc:
                print("sniffer: ошибка закрытия pcap: {}".format(exc), file=sys.stderr)
                code = 1
        for signum, handler in previous_handlers.items():
            try:
                signal.signal(signum, handler)
            except (ValueError, OSError):
                pass
    return code


if __name__ == "__main__":
    sys.exit(main())
