# Разбираю байты пакета и вывожу результат.
import ipaddress
import struct
import time
from dataclasses import dataclass, field
from typing import Any, List, Optional


@dataclass
class DecodedPacket:
    """Храню поля пакета для вывода и фильтров."""

    proto: str  # Протокол для строки вывода.
    src: str  # Адрес отправителя.
    dst: str  # Адрес получателя.
    info: str = ""  # Флаги TCP или пустая строка.
    layers: List[str] = field(default_factory=list)  # Строки для -v.
    ip_version: Optional[int] = None  # Версия IP.
    ip_src: Any = None  # IP отправителя для фильтра.
    ip_dst: Any = None  # IP получателя для фильтра.
    ip_proto: Optional[int] = None  # Номер протокола внутри IP.
    src_port: Optional[int] = None  # Порт отправителя.
    dst_port: Optional[int] = None  # Порт получателя.


# Беру буквы флагов TCP как в tcpdump; точка — это ACK.
_TCP_FLAG_CHARS = (
    (0x001, "F"),  # FIN — закрываю соединение.
    (0x002, "S"),  # SYN — начинаю соединение.
    (0x004, "R"),  # RST — сбрасываю соединение.
    (0x008, "P"),  # PSH — сразу отправляю данные.
    (0x010, "."),  # ACK — подтверждаю получение.
    (0x020, "U"),  # URG — срочные данные.
    (0x040, "E"),  # ECE — сообщаю о перегрузке.
    (0x080, "W"),  # CWR — уменьшаю окно.
    (0x100, "e"),  # NS — служебный флаг.
)


def tcp_flags_text(flags: int) -> str:
    """Собираю флаги TCP: [S], [S.] и т.п.; без флагов — [none]."""
    letters = "".join(char for bit, char in _TCP_FLAG_CHARS if flags & bit)  # Беру только включённые флаги.
    return "[" + (letters or "none") + "]"


def _mac_text(raw: bytes) -> str:
    """Превращаю 6 байт MAC в 52:54:00:12:34:56."""
    return ":".join("{:02x}".format(byte) for byte in raw)


def _endpoint(address: Any, port: int) -> str:
    """Собираю адрес с портом: IPv4:port или [IPv6]:port."""
    if address.version == 6:  # Для IPv6 нужны скобки.
        return "[{}]:{}".format(address, port)
    return "{}:{}".format(address, port)


def _fallback_ip(
    version: int, proto: int, src: Any, dst: Any, layers: List[str]
) -> DecodedPacket:
    """Вывожу IPv4(proto=N) или IPv6(nh=N), если TCP/UDP не разобран."""
    label = "IPv4(proto={})".format(proto) if version == 4 else "IPv6(nh={})".format(proto)
    return DecodedPacket(
        proto=label, src=str(src), dst=str(dst), layers=layers,
        ip_version=version, ip_src=src, ip_dst=dst, ip_proto=proto,
    )


def _decode_transport(
    segment: bytes, version: int, src: Any, dst: Any, proto: int, layers: List[str]
) -> Optional[DecodedPacket]:
    """Читаю TCP или UDP; если байтов мало — возвращаю None."""
    if proto == 6:  # 6 — это TCP.
        if len(segment) < 20:  # Заголовок TCP не короче 20 байт.
            return None
        sport, dport, seq, ack = struct.unpack_from("!HHII", segment, 0)  # Достаю порты, seq и ack.
        # Старшие 4 бита 13-го байта — длина TCP-заголовка в блоках по 4 байта.
        header_len = (segment[12] >> 4) * 4
        if header_len < 20 or header_len > len(segment):  # Длина должна быть от 20 байт и не больше сегмента.
            return None
        # Младший бит 13-го байта — NS, остальные 8 — флаги TCP.
        flags = ((segment[12] & 0x01) << 8) | segment[13]
        window, checksum = struct.unpack_from("!HH", segment, 14)  # Достаю окно и контрольную сумму.
        flags_text = tcp_flags_text(flags)
        line = (  # Собираю строку TCP для -v.
            "TCP: sport={} dport={} seq={} ack={} flags={} win={} cksum=0x{:04x}"
        ).format(sport, dport, seq, ack, flags_text, window, checksum)
        return DecodedPacket(  # Сохраняю разобранные поля TCP.
            proto="TCP", src=_endpoint(src, sport), dst=_endpoint(dst, dport),
            info=flags_text, layers=layers + [line],
            ip_version=version, ip_src=src, ip_dst=dst, ip_proto=6,
            src_port=sport, dst_port=dport,
        )

    if proto == 17:  # 17 — это UDP.
        if len(segment) < 8:  # Заголовок UDP не короче 8 байт.
            return None
        sport, dport, length, checksum = struct.unpack_from("!HHHH", segment, 0)  # Достаю порты, длину и сумму.
        line = "UDP: sport={} dport={} len={} cksum=0x{:04x}".format(  # Собираю строку UDP для -v.
            sport, dport, length, checksum
        )
        return DecodedPacket(  # Сохраняю разобранные поля UDP.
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
    if len(payload) < 20:  # IPv4-заголовок не короче 20 байт
        return lower
    (first, _tos, total_len, ident, flags_offset, ttl, proto, #flags_offset - флаги и смещение фрагмента 
     checksum, src_raw, dst_raw) = struct.unpack_from("!BBHHHBBH4s4s", payload, 0)  # Разбираю первые 20 байт IPv4.
    version = first >> 4  # Старшие 4 бита — версия.
    ihl = first & 0x0F  # Младшие 4 бита — длина заголовка.
    header_len = ihl * 4  # Перевожу длину в байты.
    # Проверяю версию 4 и длину заголовка.
    if version != 4 or ihl < 5 or header_len > len(payload):
        return lower
    src = ipaddress.IPv4Address(src_raw)  # IP-адрес отправителя.
    dst = ipaddress.IPv4Address(dst_raw)  # IP-адрес получателя.
    flags = flags_offset & 0xE000  # Беру только флаги.
    names = []  # Сюда складываю названия флагов.
    if flags & 0x8000:  # RF — резервный флаг
        names.append("RF")
    if flags & 0x4000:  # DF — не дробить пакет
        names.append("DF")
    if flags & 0x2000:  # MF — будут ещё куски
        names.append("MF")
    frag = flags_offset & 0x1FFF  # Смещение фрагмента в блоках по 8 байт.
    line = (  #                                             Собираю строку IPv4 для -v.
        "IPv4: src={} dst={} ttl={} proto={} len={} id=0x{:04x} "
        "flags={} frag={} cksum=0x{:04x}"
    ).format(src, dst, ttl, proto, total_len, ident, "+".join(names) or "none",
             frag, checksum)
    layers = [ethernet_line, line]
    fallback = _fallback_ip(4, proto, src, dst, layers)  # Запасной результат, если TCP/UDP не разобрать.

    # Проверяю первый кусок пакета.
    # Проверяю, что total_len не меньше длины заголовка.
    if frag != 0 or total_len < header_len:
        return fallback

    # Беру данные только до total_len — дальше нули.
    end = min(len(payload), total_len)
    # Отрезаю IPv4-заголовок вместе с опциями.
    segment = payload[header_len:end]
    decoded = _decode_transport(segment, 4, src, dst, proto, layers)  # Пробую TCP или UDP.
    return decoded if decoded is not None else fallback


def _decode_ipv6(
    payload: bytes, ethernet_line: str, lower: DecodedPacket
) -> DecodedPacket:
    """Разбираю IPv6; дополнительные заголовки пропускаю."""
    if len(payload) < 40:  # IPv6-заголовок не короче 40 байт.
        return lower
    first, payload_len, next_header, hop_limit = struct.unpack_from("!IHBB", payload, 0)  # Разбираю начало IPv6.
    if first >> 28 != 6:  # Проверяю версию.
        return lower
    # Вытаскиваю flow label из последних 20 бит.
    flow_label = first & 0xFFFFF
    src = ipaddress.IPv6Address(payload[8:24])  # IP-адрес отправителя.
    dst = ipaddress.IPv6Address(payload[24:40])  # IP-адрес получателя.
    line = (  # Собираю строку IPv6 для -v.
        "IPv6: src={} dst={} hop_limit={} next_header={} "
        "payload_len={} flow_label=0x{:05x}"
    ).format(src, dst, hop_limit, next_header, payload_len, flow_label)
    layers = [ethernet_line, line]
    fallback = _fallback_ip(6, next_header, src, dst, layers)  # Запасной результат, если TCP/UDP не разобрать.

    # Беру данные после IPv6-заголовка; если payload_len=0 — до конца.
    end = len(payload) if payload_len == 0 else min(len(payload), 40 + payload_len)
    segment = payload[40:end]
    decoded = _decode_transport(segment, 6, src, dst, next_header, layers)  # Пробую TCP или UDP.
    return decoded if decoded is not None else fallback


def decode_frame(frame: bytes) -> DecodedPacket:
    """Разбираю Ethernet-кадр"""
    if len(frame) < 14:  # Ethernet-заголовок не короче 14 байт.
        dst = _mac_text(frame[0:6]) if len(frame) >= 6 else "?"  # Беру MAC получателя, если он есть.
        src = _mac_text(frame[6:12]) if len(frame) >= 12 else "?"  # Беру MAC отправителя, если он есть.
        return DecodedPacket(proto="ETH(truncated)", src=src, dst=dst)

    dst_mac = _mac_text(frame[0:6])  # Вытаскиваю MAC-адрес получателя.
    src_mac = _mac_text(frame[6:12])  # Вытаскиваю MAC-адрес отправителя.
    ethertype = struct.unpack_from("!H", frame, 12)[0]  # Достаю тип следующего заголовка.
    ethernet_line = "Ethernet: src={} dst={} type=0x{:04x}".format(  # Собираю строку Ethernet для -v.
        src_mac, dst_mac, ethertype
    )
    payload = frame[14:]  # Беру данные после Ethernet.
    lower = DecodedPacket(  # Запасной результат — только Ethernet.
        proto="ETH(type=0x{:04x})".format(ethertype), src=src_mac, dst=dst_mac,
        layers=[ethernet_line],
    )
    if ethertype == 0x0800:  # Проверяю IPv4.
        return _decode_ipv4(payload, ethernet_line, lower)
    if ethertype == 0x86DD:  # Проверяю IPv6.
        return _decode_ipv6(payload, ethernet_line, lower)
    return lower  # Если это не IPv4/IPv6 — вывожу только Ethernet.


def format_timestamp(timestamp_ns: int) -> str:
    """Перевожу время в ЧЧ:ММ:СС.микросекунды."""
    seconds, nanoseconds = divmod(int(timestamp_ns), 1_000_000_000)  # Отделяю секунды от долей.
    return "{}.{:06d}".format(
        time.strftime("%H:%M:%S", time.localtime(seconds)), nanoseconds // 1000
    )


def hexdump_lines(frame: bytes) -> List[str]:
    """Вывожу байты кадра в hex."""
    result = []  # Сюда складываю строки дампа.
    for offset in range(0, len(frame), 16):  # Иду по кадру по 16 байт.
        chunk = frame[offset:offset + 16]  # Беру очередные 16 байт.
        hex_part = " ".join("{:02x}".format(byte) for byte in chunk)  # Делаю hex через пробел.
        ascii_part = "".join(  # Собираю текстовую часть.
            chr(byte) if 0x20 <= byte <= 0x7E else "." for byte in chunk  # Буквы оставляю, остальное — точка.
        )
        # Добавляю пробелы, чтобы столбцы не съезжали.
        result.append("{:04x}  {:<47}  {}".format(offset, hex_part, ascii_part))
    return result


def format_packet( #итоговый вывод
    interface: str, timestamp_ns: int, frame: bytes, decoded: DecodedPacket,
    verbose: bool = False, show_hex: bool = False, wire_len: Optional[int] = None,
) -> str:
    """Собираю строку для вывода одного пакета."""
    length = len(frame) if wire_len is None else int(wire_len)  # Беру длину из сети или из кадра.
    summary = "{} {} {} {} > {} {}".format(  # Собираю основную строку.
        format_timestamp(timestamp_ns), interface, decoded.proto,
        decoded.src, decoded.dst, length,
    )
    if decoded.info:
        summary += " " + decoded.info
    lines = [summary]
    if verbose:  # Если нужен подробный вывод (-v), то добавляю строки заголовков.
        lines.extend("    " + layer for layer in decoded.layers)
    if show_hex:  # Если нужен hex-дамп.
        lines.extend(hexdump_lines(frame))
    return "\n".join(lines) + "\n"
