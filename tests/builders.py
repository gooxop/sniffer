# -*- coding: utf-8 -*-
"""Сборщики синтетических Ethernet/IPv4/IPv6/TCP/UDP-кадров для unit-тестов.

Контрольные суммы намеренно задаются вручную: разбор заголовков не обязан
пересчитывать или проверять их, он должен выводить значения из полей.
"""

from __future__ import annotations

import struct


def mac(text):
    raw = bytes.fromhex(text.replace(":", "").replace("-", ""))
    assert len(raw) == 6
    return raw


def ethernet(payload=b"", dst="00:11:22:33:44:55", src="52:54:00:12:34:56", ethertype=0x0800):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(
    payload=b"",
    src="192.168.1.10",
    dst="93.184.216.34",
    proto=6,
    ttl=64,
    ident=0x1C46,
    flags=0x4000,
    frag=0,
    options=b"",
    total_len=None,
    checksum=0x26E9,
    version=4,
    ihl=None,
    tos=0,
):
    if ihl is None:
        ihl = 5 + len(options) // 4
    header_len = ihl * 4
    if total_len is None:
        total_len = header_len + len(payload)
    first = ((version & 0x0F) << 4) | (ihl & 0x0F)
    flags_and_offset = (flags & 0xE000) | (frag & 0x1FFF)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        first,
        tos,
        total_len,
        ident,
        flags_and_offset,
        ttl,
        proto,
        checksum,
        bytes(map(int, src.split("."))),
        bytes(map(int, dst.split("."))),
    )
    if header_len > 20:
        opt = options[: header_len - 20]
        opt += b"\x00" * (header_len - 20 - len(opt))
        header += opt
    return header + payload


def ipv6(
    payload=b"",
    src="2001:db8::1",
    dst="2001:db8::2",
    next_header=17,
    hop_limit=64,
    flow=0x12345,
    traffic_class=0,
    payload_len=None,
    version=6,
):
    import ipaddress

    if payload_len is None:
        payload_len = len(payload)
    first = ((version & 0x0F) << 28) | ((traffic_class & 0xFF) << 20) | (flow & 0xFFFFF)
    header = struct.pack(
        "!IHBB16s16s",
        first,
        payload_len,
        next_header,
        hop_limit,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return header + payload


def tcp(
    sport=51544,
    dport=443,
    seq=1032657110,
    ack=0,
    flags=0x02,
    window=64240,
    checksum=0x3B9E,
    urgent=0,
    options=b"",
    data_offset=None,
    ns=False,
    payload=b"",
):
    if data_offset is None:
        data_offset = 5 + len(options) // 4
    byte12 = ((data_offset & 0x0F) << 4) | (1 if ns else 0)
    header = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        byte12,
        flags & 0xFF,
        window,
        checksum,
        urgent,
    )
    return header + options + payload


def udp(sport=53000, dport=53, payload=b"", length=None, checksum=0x1234):
    if length is None:
        length = 8 + len(payload)
    return struct.pack("!HHHH", sport, dport, length, checksum) + payload
