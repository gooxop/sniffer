"""Разбор кадра Ethernet и форматирование вывода сниффера.

Модуль ничего не знает о сокетах и pcap-файлах: на вход подаётся bytes
кадра, на выходе — объект DecodedPacket.  Любая обрезанная или некорректная
последовательность байт должна разбираться без исключений: в худшем случае
разбор останавливается на последнем успешно разобранном уровне.
"""

from __future__ import annotations

import ipaddress
import struct
import time
from typing import List, Optional, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class DecodedPacket:
    """Результат разбора одного кадра.

    proto/src/dst/info — поля итоговой строки.  layers — строки для -v без
    отступа.  Остальные поля нужны фильтрам.
    """

    __slots__ = (
        "proto",
        "src",
        "dst",
        "info",
        "layers",
        "ip_version",
        "ip_src",
        "ip_dst",
        "ip_proto",
        "src_port",
        "dst_port",
    )

    def __init__(
        self,
        proto: str,
        src: str,
        dst: str,
        info: str = "",
        layers: Optional[List[str]] = None,
        ip_version: Optional[int] = None,
        ip_src: Optional[IPAddress] = None,
        ip_dst: Optional[IPAddress] = None,
        ip_proto: Optional[int] = None,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
    ) -> None:
        self.proto = proto
        self.src = src
        self.dst = dst
        self.info = info
        self.layers = layers if layers is not None else []
        self.ip_version = ip_version
        self.ip_src = ip_src
        self.ip_dst = ip_dst
        self.ip_proto = ip_proto
        self.src_port = src_port
        self.dst_port = dst_port

    def __repr__(self) -> str:  # удобно в интерактивной отладке и тестах
        return (
            "DecodedPacket(proto={!r}, src={!r}, dst={!r}, info={!r}, "
            "layers={!r}, ip_version={!r}, ip_proto={!r}, "
            "src_port={!r}, dst_port={!r})"
        ).format(
            self.proto,
            self.src,
            self.dst,
            self.info,
            self.layers,
            self.ip_version,
            self.ip_proto,
            self.src_port,
            self.dst_port,
        )


# Порядок символов и их значения совпадают с tcpdump (print-tcp.c):
# FIN, SYN, RST, PSH, ACK(.), URG, ECE(E), CWR(W), AE(e).
# Бит 0x100 — бывший NS (ECN-nonce), который современный tcpdump
# показывает как AE (Accurate ECN).
_TCP_FLAG_CHARS = (
    (0x001, "F"),
    (0x002, "S"),
    (0x004, "R"),
    (0x008, "P"),
    (0x010, "."),
    (0x020, "U"),
    (0x040, "E"),
    (0x080, "W"),
    (0x100, "e"),
)


def tcp_flags_notation(flags: int) -> str:
    """Вернуть TCP-флаги в квадратных скобках в нотации tcpdump."""
    text = "".join(char for bit, char in _TCP_FLAG_CHARS if flags & bit)
    return "[" + (text if text else "none") + "]"


def _format_mac(raw: bytes) -> str:
    return ":".join("{:02x}".format(byte) for byte in raw)


def _ipv4_flags_text(flags_and_offset: int) -> str:
    """Флаги IPv4: RF (reserved), DF, MF; отсутствие флагов — none."""
    names = []
    if flags_and_offset & 0x8000:
        names.append("RF")
    if flags_and_offset & 0x4000:
        names.append("DF")
    if flags_and_offset & 0x2000:
        names.append("MF")
    return "+".join(names) if names else "none"


def _fallback_ip(
    ip_version: int,
    ip_proto: int,
    ip_src: IPAddress,
    ip_dst: IPAddress,
    layers: List[str],
) -> DecodedPacket:
    if ip_version == 4:
        label = "IPv4(proto={})".format(ip_proto)
    else:
        label = "IPv6(nh={})".format(ip_proto)
    return DecodedPacket(
        proto=label,
        src=str(ip_src),
        dst=str(ip_dst),
        info="",
        layers=layers,
        ip_version=ip_version,
        ip_src=ip_src,
        ip_dst=ip_dst,
        ip_proto=ip_proto,
    )


def _decode_tcp(
    segment: bytes,
    ip_version: int,
    ip_src: IPAddress,
    ip_dst: IPAddress,
    layers: List[str],
) -> Optional[DecodedPacket]:
    """Разобрать TCP-заголовок; None означает «заголовок неполный/битый»."""
    if len(segment) < 20:
        return None

    sport, dport, seq, ack = struct.unpack_from("!HHII", segment, 0)
    data_offset = (segment[12] >> 4) * 4
    # data_offset обязан быть >= 20 и не выходить за пределы сегмента.
    # Именно эта проверка позволяет корректно пропускать TCP-опции.
    if data_offset < 20 or data_offset > len(segment):
        return None

    flags = ((segment[12] & 0x01) << 8) | segment[13]
    flags_text = tcp_flags_notation(flags)
    window, checksum = struct.unpack_from("!HH", segment, 14)

    layer = (
        "TCP: sport={sport} dport={dport} seq={seq} ack={ack} "
        "flags={flags} win={window} cksum=0x{checksum:04x}"
    ).format(
        sport=sport,
        dport=dport,
        seq=seq,
        ack=ack,
        flags=flags_text,
        window=window,
        checksum=checksum,
    )

    if ip_version == 6:
        src_text = "[{}]:{}".format(ip_src, sport)
        dst_text = "[{}]:{}".format(ip_dst, dport)
    else:
        src_text = "{}:{}".format(ip_src, sport)
        dst_text = "{}:{}".format(ip_dst, dport)

    return DecodedPacket(
        proto="TCP",
        src=src_text,
        dst=dst_text,
        info=flags_text,
        layers=layers + [layer],
        ip_version=ip_version,
        ip_src=ip_src,
        ip_dst=ip_dst,
        ip_proto=6,
        src_port=sport,
        dst_port=dport,
    )


def _decode_udp(
    segment: bytes,
    ip_version: int,
    ip_src: IPAddress,
    ip_dst: IPAddress,
    layers: List[str],
) -> Optional[DecodedPacket]:
    """Разобрать UDP-заголовок; None означает «заголовок неполный»."""
    if len(segment) < 8:
        return None

    sport, dport, length, checksum = struct.unpack_from("!HHHH", segment, 0)
    layer = (
        "UDP: sport={sport} dport={dport} len={length} cksum=0x{checksum:04x}"
    ).format(sport=sport, dport=dport, length=length, checksum=checksum)

    if ip_version == 6:
        src_text = "[{}]:{}".format(ip_src, sport)
        dst_text = "[{}]:{}".format(ip_dst, dport)
    else:
        src_text = "{}:{}".format(ip_src, sport)
        dst_text = "{}:{}".format(ip_dst, dport)

    return DecodedPacket(
        proto="UDP",
        src=src_text,
        dst=dst_text,
        info="",
        layers=layers + [layer],
        ip_version=ip_version,
        ip_src=ip_src,
        ip_dst=ip_dst,
        ip_proto=17,
        src_port=sport,
        dst_port=dport,
    )


def _decode_ipv4(
    payload: bytes,
    src_mac: str,
    dst_mac: str,
    ethernet_layer: str,
    l2_fallback: DecodedPacket,
) -> DecodedPacket:
    """Разобрать IPv4 и транспорт внутри payload кадра Ethernet."""
    if len(payload) < 20:
        return l2_fallback

    version_ihl, _tos, total_len, ident, flags_and_offset, ttl, proto, checksum, src_raw, dst_raw = (
        struct.unpack_from("!BBHHHBBH4s4s", payload, 0)
    )
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F
    if version != 4 or ihl < 5:
        return l2_fallback

    header_len = ihl * 4
    if header_len > len(payload):
        # Заголовок с опциями обещает больше байт, чем есть в кадре.
        return l2_fallback

    ip_src = ipaddress.IPv4Address(src_raw)
    ip_dst = ipaddress.IPv4Address(dst_raw)
    frag_offset = flags_and_offset & 0x1FFF
    flags_text = _ipv4_flags_text(flags_and_offset & 0xE000)

    # Поле len здесь — полная длина datagram из заголовка IPv4 (без Ethernet).
    ipv4_layer = (
        "IPv4: src={src} dst={dst} ttl={ttl} proto={proto} len={total_len} "
        "id=0x{ident:04x} flags={flags} frag={frag} cksum=0x{cksum:04x}"
    ).format(
        src=ip_src,
        dst=ip_dst,
        ttl=ttl,
        proto=proto,
        total_len=total_len,
        ident=ident,
        flags=flags_text,
        frag=frag_offset,
        cksum=checksum,
    )
    layers = [ethernet_layer, ipv4_layer]
    fallback = _fallback_ip(4, proto, ip_src, ip_dst, layers)

    if frag_offset != 0:
        # В последующих фрагментах нет транспортного заголовка.
        return fallback
    if total_len < header_len:
        # Некорректная полная длина: транспорту доверять нельзя.
        return fallback

    # Отбрасываем Ethernet-паддинг: транспорт заканчивается по total_len.
    end = min(len(payload), total_len)
    segment = payload[header_len:end]

    if proto == 6:
        decoded = _decode_tcp(segment, 4, ip_src, ip_dst, layers)
        if decoded is not None:
            return decoded
    elif proto == 17:
        decoded = _decode_udp(segment, 4, ip_src, ip_dst, layers)
        if decoded is not None:
            return decoded

    return fallback


def _decode_ipv6(
    payload: bytes,
    src_mac: str,
    dst_mac: str,
    ethernet_layer: str,
    l2_fallback: DecodedPacket,
) -> DecodedPacket:
    """Разобрать базовый заголовок IPv6 и непосредственно следующий TCP/UDP."""
    if len(payload) < 40:
        return l2_fallback

    version = payload[0] >> 4
    if version != 6:
        return l2_fallback

    # 20-битный flow label занимает младшие 20 бит первых четырёх байт:
    # младшая тетрада байта 1, затем байты 2 и 3.  Младшая тетрада байта 0 —
    # это старшие 4 бита traffic class, а не flow label.
    flow_label = ((payload[1] & 0x0F) << 16) | (payload[2] << 8) | payload[3]
    payload_len, next_header, hop_limit = struct.unpack_from("!HBB", payload, 4)
    ip_src = ipaddress.IPv6Address(payload[8:24])
    ip_dst = ipaddress.IPv6Address(payload[24:40])

    ipv6_layer = (
        "IPv6: src={src} dst={dst} hop_limit={hop_limit} next_header={next_header} "
        "payload_len={payload_len} flow_label=0x{flow_label:05x}"
    ).format(
        src=ip_src,
        dst=ip_dst,
        hop_limit=hop_limit,
        next_header=next_header,
        payload_len=payload_len,
        flow_label=flow_label,
    )
    layers = [ethernet_layer, ipv6_layer]
    fallback = _fallback_ip(6, next_header, ip_src, ip_dst, layers)

    # Расширенные заголовки IPv6 не разбираем: next_header — это номер
    # непосредственно вложенного протокола (для расширения будет его номер).
    # payload_len == 0 трактуем как отсутствие ограничения (jumbogram/пусто).
    if payload_len == 0:
        end = len(payload)
    else:
        end = min(len(payload), 40 + payload_len)
    segment = payload[40:end]

    if next_header == 6:
        decoded = _decode_tcp(segment, 6, ip_src, ip_dst, layers)
        if decoded is not None:
            return decoded
    elif next_header == 17:
        decoded = _decode_udp(segment, 6, ip_src, ip_dst, layers)
        if decoded is not None:
            return decoded

    return fallback


def decode_frame(frame: bytes) -> DecodedPacket:
    """Разобрать Ethernet-кадр целиком, не бросая исключений на мусоре."""
    length = len(frame)

    # Неполный Ethernet-заголовок: адреса выводим, только если они целиком есть.
    if length < 14:
        dst_mac = _format_mac(frame[0:6]) if length >= 6 else "?"
        src_mac = _format_mac(frame[6:12]) if length >= 12 else "?"
        return DecodedPacket(proto="ETH(truncated)", src=src_mac, dst=dst_mac)

    dst_mac = _format_mac(frame[0:6])
    src_mac = _format_mac(frame[6:12])
    ethertype = (frame[12] << 8) | frame[13]

    ethernet_layer = "Ethernet: src={} dst={} type=0x{:04x}".format(
        src_mac, dst_mac, ethertype
    )
    payload = frame[14:]
    l2_fallback = DecodedPacket(
        proto="ETH(type=0x{:04x})".format(ethertype),
        src=src_mac,
        dst=dst_mac,
        info="",
        layers=[ethernet_layer],
    )

    if ethertype == 0x0800:
        return _decode_ipv4(
            payload, src_mac, dst_mac, ethernet_layer, l2_fallback
        )
    if ethertype == 0x86DD:
        return _decode_ipv6(
            payload, src_mac, dst_mac, ethernet_layer, l2_fallback
        )

    # ARP (0x0806), неизвестные EtherType и всё, что не IPv4/IPv6.
    return l2_fallback


def format_timestamp(timestamp_ns: int) -> str:
    """Локальное время захвата в формате HH:MM:SS.ffffff."""
    seconds, nanoseconds = divmod(int(timestamp_ns), 1_000_000_000)
    local = time.localtime(seconds)
    return "{}.{:06d}".format(
        time.strftime("%H:%M:%S", local), nanoseconds // 1000
    )


def hexdump_lines(frame: bytes) -> List[str]:
    """Hex-дамп всего кадра: 16 байт в строке, смещение и ASCII."""
    lines = []
    for offset in range(0, len(frame), 16):
        chunk = frame[offset : offset + 16]
        hex_part = " ".join("{:02x}".format(byte) for byte in chunk)
        if len(chunk) < 16:
            hex_part += " " * (3 * (16 - len(chunk)))
        ascii_part = "".join(
            chr(byte) if 0x20 <= byte <= 0x7E else "." for byte in chunk
        )
        lines.append("{:04x}  {}  {}".format(offset, hex_part, ascii_part))
    return lines


def format_packet(
    interface: str,
    timestamp_ns: int,
    frame: bytes,
    decoded: DecodedPacket,
    verbose: bool = False,
    hexdump: bool = False,
    wire_len: Optional[int] = None,
) -> str:
    """Сформировать полный текстовый блок пакета (со всеми переводами строк).

    Порядок при -v и -x: строка пакета, затем строки заголовков, затем дамп.
    """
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
    if hexdump:
        lines.extend(hexdump_lines(frame))
    return "\n".join(lines) + "\n"
