# -*- coding: utf-8 -*-
"""Unit-тесты разбора Ethernet/IPv4/IPv6/TCP/UDP, -v, -x и TIME."""

from __future__ import annotations

import ipaddress
import random
import re
import time
import unittest

from tests.builders import ethernet, ipv4, ipv6, tcp, udp
from snifferlib.packet import (
    decode_frame,
    format_packet,
    format_timestamp,
    hexdump_lines,
    tcp_flags_notation,
)


def _local_seconds(year, month, day, hour, minute, second):
    return int(time.mktime((year, month, day, hour, minute, second, 0, 0, -1)))


SAMPLE_NS = _local_seconds(2026, 12, 19, 21, 52, 1) * 1_000_000_000 + 483_920_000

# 20 байт TCP-опций: именно столько нужно, чтобы IPv4 len=60 и кадр был 74 байта.
TCP_OPTIONS_20 = bytes.fromhex(
    "020405b4"  # MSS
    "0402"      # SACK permitted
    "080a0000000000000000"  # timestamp
    "01030307"  # NOP, NOP, window scale
)


def sample_tcp_syn_frame():
    segment = tcp(options=TCP_OPTIONS_20)
    datagram = ipv4(
        payload=segment,
        src="192.168.1.10",
        dst="93.184.216.34",
        proto=6,
        ttl=64,
        ident=0x1C46,
        flags=0x4000,
        frag=0,
        checksum=0x26E9,
    )
    return ethernet(
        payload=datagram,
        src="52:54:00:12:34:56",
        dst="00:11:22:33:44:55",
        ethertype=0x0800,
    )


class SampleOutputTest(unittest.TestCase):
    def test_ipv4_tcp_syn_matches_assignment_example(self):
        frame = sample_tcp_syn_frame()
        self.assertEqual(len(frame), 74)
        self.assertEqual(len(TCP_OPTIONS_20), 20)
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "TCP")
        self.assertEqual(decoded.src, "192.168.1.10:51544")
        self.assertEqual(decoded.dst, "93.184.216.34:443")
        self.assertEqual(decoded.info, "[S]")
        self.assertEqual(decoded.layers, [
            "Ethernet: src=52:54:00:12:34:56 dst=00:11:22:33:44:55 type=0x0800",
            "IPv4: src=192.168.1.10 dst=93.184.216.34 ttl=64 proto=6 len=60 "
            "id=0x1c46 flags=DF frag=0 cksum=0x26e9",
            "TCP: sport=51544 dport=443 seq=1032657110 ack=0 flags=[S] "
            "win=64240 cksum=0x3b9e",
        ])
        self.assertEqual(decoded.ip_version, 4)
        self.assertEqual(decoded.ip_proto, 6)
        self.assertEqual(decoded.ip_src, ipaddress.ip_address("192.168.1.10"))
        self.assertEqual(decoded.ip_dst, ipaddress.ip_address("93.184.216.34"))
        self.assertEqual(decoded.src_port, 51544)
        self.assertEqual(decoded.dst_port, 443)

        expected = (
            "21:52:01.483920 eth0 TCP 192.168.1.10:51544 > 93.184.216.34:443 74 [S]\n"
            "    Ethernet: src=52:54:00:12:34:56 dst=00:11:22:33:44:55 type=0x0800\n"
            "    IPv4: src=192.168.1.10 dst=93.184.216.34 ttl=64 proto=6 len=60 "
            "id=0x1c46 flags=DF frag=0 cksum=0x26e9\n"
            "    TCP: sport=51544 dport=443 seq=1032657110 ack=0 flags=[S] "
            "win=64240 cksum=0x3b9e\n"
        )
        self.assertEqual(
            format_packet("eth0", SAMPLE_NS, frame, decoded, verbose=True),
            expected,
        )
        self.assertEqual(
            format_packet("eth0", SAMPLE_NS, frame, decoded, verbose=False),
            expected.splitlines(True)[0],
        )

    def test_time_format_truncates_to_microseconds(self):
        self.assertEqual(format_timestamp(SAMPLE_NS), "21:52:01.483920")
        self.assertEqual(format_timestamp(SAMPLE_NS + 999), "21:52:01.483920")
        self.assertEqual(format_timestamp(SAMPLE_NS + 1000), "21:52:01.483921")
        self.assertRegex(format_timestamp(SAMPLE_NS), r"^\d{2}:\d{2}:\d{2}\.\d{6}$")

    def test_verbose_and_hexdump_order(self):
        frame = sample_tcp_syn_frame()
        decoded = decode_frame(frame)
        text = format_packet("eth0", SAMPLE_NS, frame, decoded, verbose=True, hexdump=True)
        lines = text.splitlines()
        self.assertFalse(lines[0].startswith(" "))
        self.assertTrue(lines[1].startswith("    Ethernet:"))
        self.assertTrue(lines[2].startswith("    IPv4:"))
        self.assertTrue(lines[3].startswith("    TCP:"))
        self.assertTrue(lines[4].startswith("0000  "))
        self.assertTrue(lines[5].startswith("0010  "))
        self.assertEqual(len(lines), 9)  # строка + 3 заголовка + 5 строк дампа (74 байта)
        # Полный hex-дамп содержит ровно байты кадра, без потерь и добавлений.
        dumped = bytearray()
        for line in lines[4:]:
            hex_part = line[6:53].strip()
            dumped.extend(int(part, 16) for part in hex_part.split())
        self.assertEqual(bytes(dumped), frame)

    def test_hexdump_matches_assignment_fragment(self):
        data = bytes.fromhex(
            "00 11 22 33 44 55 52 54 00 12 34 56 08 00 45 00"
            " 00 3c 1c 46 40 00 40 06 26 e9 c0 a8 01 0a 5d b8"
        )
        self.assertEqual(hexdump_lines(data), [
            '0000  00 11 22 33 44 55 52 54 00 12 34 56 08 00 45 00  .."3DURT..4V..E.',
            '0010  00 3c 1c 46 40 00 40 06 26 e9 c0 a8 01 0a 5d b8  .<.F@.@.&.....].',
        ])

    def test_hexdump_partial_line_padding_and_ascii(self):
        data = b"0123456789abcdefxyz"  # 19 байт: полная строка + 3 байта
        lines = hexdump_lines(data)
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertEqual(len(line[6:53]), 47)  # hex-колонка всегда одинаковая
            self.assertEqual(line[53:55], "  ")
        self.assertEqual(lines[0][:6], "0000  ")
        self.assertEqual(lines[1][:6], "0010  ")
        self.assertEqual(lines[0][55:], "0123456789abcdef")
        self.assertEqual(lines[1][6:53], "78 79 7a" + " " * (47 - 8))
        self.assertEqual(lines[1][55:], "xyz")
        # В ASCII 0x20 и 0x7e печатаются как есть, 0x1f/0x7f — точками.
        weird = hexdump_lines(b"\x1f\x20\x7e\x7f")
        self.assertEqual(weird[0][55:], ". ~.")
        self.assertEqual(hexdump_lines(b""), [])


class HeaderDecodingTest(unittest.TestCase):
    def test_ipv4_options_and_tcp_options_and_payload(self):
        ip_options = bytes.fromhex("0101010101010101")  # 8 NOP: IHL=7, 28 байт
        tcp_options = bytes.fromhex("010101010101010101010101")  # 12 NOP: offset=8
        payload = b"GET / HTTP/1.0\r\n\r\n"
        segment = tcp(
            sport=12345, dport=80, seq=42, ack=7, flags=0x18,
            window=1000, checksum=0xABCD, options=tcp_options, payload=payload,
        )
        datagram = ipv4(
            payload=segment, src="10.1.2.3", dst="10.4.5.6", proto=6, ttl=55,
            ident=0x00FF, flags=0x4000, options=ip_options, checksum=0xBEEF,
        )
        frame = ethernet(payload=datagram, src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "TCP")
        self.assertEqual(decoded.info, "[P.]")
        self.assertEqual(decoded.src, "10.1.2.3:12345")
        self.assertEqual(decoded.dst, "10.4.5.6:80")
        self.assertEqual(decoded.src_port, 12345)
        self.assertEqual(decoded.dst_port, 80)
        total_len = 28 + 32 + len(payload)
        self.assertEqual(decoded.layers[1], (
            "IPv4: src=10.1.2.3 dst=10.4.5.6 ttl=55 proto=6 len={} "
            "id=0x00ff flags=DF frag=0 cksum=0xbeef".format(total_len)
        ))
        self.assertEqual(decoded.layers[2], (
            "TCP: sport=12345 dport=80 seq=42 ack=7 flags=[P.] win=1000 cksum=0xabcd"
        ))
        # Даже при большом payload данные после TCP-опций не мешают разбору.
        self.assertEqual(len(decoded.layers), 3)

    def test_ipv4_udp_and_ethernet_padding(self):
        payload = b"hello"
        datagram = ipv4(
            payload=udp(sport=53000, dport=53, payload=payload, length=13, checksum=0x2222),
            src="192.168.1.5", dst="8.8.8.8", proto=17, ttl=63,
            ident=0x1234, flags=0, checksum=0x1111,
        )
        unpadded = ethernet(payload=datagram, ethertype=0x0800)
        frame = unpadded + b"\x00" * 18  # Ethernet-паддинг сверх IPv4 total length
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "UDP")
        self.assertEqual(decoded.src, "192.168.1.5:53000")
        self.assertEqual(decoded.dst, "8.8.8.8:53")
        self.assertEqual(decoded.info, "")
        self.assertEqual(decoded.src_port, 53000)
        self.assertEqual(decoded.dst_port, 53)
        self.assertEqual(decoded.ip_proto, 17)
        self.assertEqual(decoded.layers[1], (
            "IPv4: src=192.168.1.5 dst=8.8.8.8 ttl=63 proto=17 len=33 "
            "id=0x1234 flags=none frag=0 cksum=0x1111"
        ))
        self.assertEqual(
            decoded.layers[2],
            "UDP: sport=53000 dport=53 len=13 cksum=0x2222",
        )
        out = format_packet("eth0", SAMPLE_NS, frame, decoded, verbose=True)
        self.assertEqual(out.splitlines()[0], (
            "21:52:01.483920 eth0 UDP 192.168.1.5:53000 > 8.8.8.8:53 {}"
        ).format(len(frame)))
        self.assertEqual(len(out.splitlines()), 4)
        self.assertEqual(decoded.layers[0], (
            "Ethernet: src=52:54:00:12:34:56 dst=00:11:22:33:44:55 type=0x0800"
        ))

    def test_ipv6_udp_flow_label_and_brackets(self):
        payload = b"abcdef"
        frame = ethernet(
            ethertype=0x86DD,
            payload=ipv6(
                src="2001:db8::1", dst="2001:db8::2", next_header=17,
                hop_limit=64, flow=0x12345,
                payload=udp(sport=53, dport=41000, payload=payload, length=14, checksum=0xBEEF),
            ),
        )
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "UDP")
        self.assertEqual(decoded.src, "[2001:db8::1]:53")
        self.assertEqual(decoded.dst, "[2001:db8::2]:41000")
        self.assertEqual(decoded.info, "")
        self.assertEqual(decoded.ip_version, 6)
        self.assertEqual(decoded.ip_proto, 17)
        self.assertEqual(decoded.src_port, 53)
        self.assertEqual(decoded.dst_port, 41000)
        self.assertEqual(decoded.layers, [
            "Ethernet: src=52:54:00:12:34:56 dst=00:11:22:33:44:55 type=0x86dd",
            "IPv6: src=2001:db8::1 dst=2001:db8::2 hop_limit=64 next_header=17 "
            "payload_len=14 flow_label=0x12345",
            "UDP: sport=53 dport=41000 len=14 cksum=0xbeef",
        ])
        self.assertEqual(len(frame), 14 + 40 + 8 + len(payload))
        line = format_packet("eth0", SAMPLE_NS, frame, decoded).splitlines()[0]
        self.assertEqual(line, (
            "21:52:01.483920 eth0 UDP [2001:db8::1]:53 > [2001:db8::2]:41000 68"
        ))

    def test_ipv6_tcp_syn_ack_and_flow_label_zero(self):
        segment = tcp(
            sport=443, dport=51544, seq=3547513035, ack=531236121,
            flags=0x12, window=29184, checksum=0xDAEE,
        )
        frame = ethernet(
            ethertype=0x86DD,
            payload=ipv6(
                src="2001:0db8:0000:0000:0000:0000:0000:0001",
                dst="2001:db8::2", next_header=6, hop_limit=60, flow=0,
                payload=segment,
            ),
        )
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "TCP")
        self.assertEqual(decoded.src, "[2001:db8::1]:443")
        self.assertEqual(decoded.dst, "[2001:db8::2]:51544")
        self.assertEqual(decoded.info, "[S.]")
        self.assertEqual(decoded.ip_version, 6)
        self.assertEqual(decoded.ip_proto, 6)
        self.assertEqual(decoded.layers[1], (
            "IPv6: src=2001:db8::1 dst=2001:db8::2 hop_limit=60 next_header=6 "
            "payload_len=20 flow_label=0x00000"
        ))
        self.assertEqual(decoded.layers[2], (
            "TCP: sport=443 dport=51544 seq=3547513035 ack=531236121 "
            "flags=[S.] win=29184 cksum=0xdaee"
        ))
        self.assertIn("TCP [2001:db8::1]:443 > [2001:db8::2]:51544 74 [S.]",
                      format_packet("eth0", SAMPLE_NS, frame, decoded))

    def test_tcp_flag_notation(self):
        cases = {
            0x00: "[none]",
            0x01: "[F]",
            0x02: "[S]",
            0x04: "[R]",
            0x08: "[P]",
            0x10: "[.]",
            0x20: "[U]",
            0x40: "[E]",
            0x80: "[W]",
            0x100: "[e]",
            0x03: "[FS]",
            0x12: "[S.]",
            0x10 | 0x08: "[P.]",
            0x10 | 0x01: "[F.]",
            0x10 | 0x04: "[R.]",
            0x19: "[FP.]",
            0xC0: "[EW]",
            0x1FF: "[FSRP.UEWe]",
        }
        for flags, expected in cases.items():
            self.assertEqual(tcp_flags_notation(flags), expected, hex(flags))
        # Полный 9-битный flags из заголовка: NS/AE (bit 8) тоже попадает в скобки.
        frame = ethernet(payload=ipv4(payload=tcp(flags=0x12, ns=True)))
        self.assertEqual(decode_frame(frame).info, "[S.e]")

    def test_ipv4_flag_names_and_fragment_field(self):
        cases = {
            0x0000: "flags=none frag=0",
            0x4000: "flags=DF frag=0",
            0x2000: "flags=MF frag=0",
            0x6000: "flags=DF+MF frag=0",
            0x8000: "flags=RF frag=0",
            0x2000 | 185: "flags=MF frag=185",
        }
        for bits, expected in cases.items():
            flags = bits & 0xE000
            frag = bits & 0x1FFF
            frame = ethernet(payload=ipv4(payload=tcp(), flags=flags, frag=frag, proto=6))
            layer = decode_frame(frame).layers[1]
            self.assertIn(expected, layer, hex(bits))


class FallbackAndRobustnessTest(unittest.TestCase):
    def test_arp_fallback(self):
        arp_payload = bytes.fromhex(
            "0001080006040001 525400123456 c0a8010a 000000000000 08080808"
        )
        frame = ethernet(
            payload=arp_payload, dst="ff:ff:ff:ff:ff:ff",
            src="52:54:00:12:34:56", ethertype=0x0806,
        )
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "ETH(type=0x0806)")
        self.assertEqual(decoded.src, "52:54:00:12:34:56")
        self.assertEqual(decoded.dst, "ff:ff:ff:ff:ff:ff")
        self.assertEqual(decoded.info, "")
        self.assertEqual(len(decoded.layers), 1)
        self.assertEqual(decoded.layers[0], (
            "Ethernet: src=52:54:00:12:34:56 dst=ff:ff:ff:ff:ff:ff type=0x0806"
        ))
        self.assertEqual(decoded.ip_src, None)
        self.assertEqual(decoded.src_port, None)
        line = format_packet("eth0", SAMPLE_NS, frame, decoded).splitlines()[0]
        self.assertEqual(
            line,
            "21:52:01.483920 eth0 ETH(type=0x0806) 52:54:00:12:34:56 > "
            "ff:ff:ff:ff:ff:ff 42",
        )

    def test_unknown_ethertype_and_short_payload(self):
        frame = ethernet(payload=b"\x01\x02\x03", dst="02:00:00:00:00:99", ethertype=0x88B5)
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "ETH(type=0x88b5)")
        self.assertEqual(decoded.src, "52:54:00:12:34:56")
        self.assertEqual(decoded.dst, "02:00:00:00:00:99")
        self.assertEqual(len(decoded.layers), 1)
        # Ethernet-заголовок есть, но IPv4 пуст/обрезан — остаёмся на L2.
        for payload in (b"", b"\x45" * 19):
            decoded = decode_frame(ethernet(payload=payload, ethertype=0x0800))
            self.assertEqual(decoded.proto, "ETH(type=0x0800)")
            self.assertEqual(len(decoded.layers), 1)
        for payload in (b"", b"\x60" * 39):
            decoded = decode_frame(ethernet(payload=payload, ethertype=0x86DD))
            self.assertEqual(decoded.proto, "ETH(type=0x86dd)")
            self.assertEqual(len(decoded.layers), 1)

    def test_incomplete_ethernet(self):
        frame = sample_tcp_syn_frame()
        for length in range(0, 6):
            decoded = decode_frame(frame[:length])
            self.assertEqual(decoded.proto, "ETH(truncated)")
            self.assertEqual((decoded.src, decoded.dst), ("?", "?"))
            self.assertEqual(decoded.layers, [])
        decoded = decode_frame(frame[:6])
        self.assertEqual(decoded.proto, "ETH(truncated)")
        self.assertEqual(decoded.dst, "00:11:22:33:44:55")
        self.assertEqual(decoded.src, "?")
        decoded = decode_frame(frame[:13])
        self.assertEqual(decoded.proto, "ETH(truncated)")
        self.assertEqual(decoded.dst, "00:11:22:33:44:55")
        self.assertEqual(decoded.src, "52:54:00:12:34:56")
        self.assertEqual(decoded.layers, [])

    def test_ipv4_icmp_fallback(self):
        payload = bytes.fromhex("0800000000010001")
        frame = ethernet(payload=ipv4(
            payload=payload, src="192.168.1.10", dst="8.8.8.8", proto=1,
            ttl=64, ident=0x2222, flags=0, checksum=0x3333,
        ))
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "IPv4(proto=1)")
        self.assertEqual(decoded.src, "192.168.1.10")
        self.assertEqual(decoded.dst, "8.8.8.8")
        self.assertEqual(decoded.info, "")
        self.assertEqual(decoded.ip_version, 4)
        self.assertEqual(decoded.ip_proto, 1)
        self.assertEqual(decoded.src_port, None)
        self.assertEqual(len(decoded.layers), 2)
        self.assertTrue(decoded.layers[1].endswith("proto=1 len=28 id=0x2222 flags=none frag=0 cksum=0x3333"))
        self.assertEqual(format_packet("eth0", SAMPLE_NS, frame, decoded).splitlines()[0],
                         "21:52:01.483920 eth0 IPv4(proto=1) 192.168.1.10 > 8.8.8.8 42")

    def test_ipv4_unknown_protocol_fallback(self):
        frame = ethernet(payload=ipv4(payload=b"xyz", proto=47, flags=0, ident=1, checksum=0))
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "IPv4(proto=47)")
        self.assertEqual(decoded.src, "192.168.1.10")
        self.assertEqual(decoded.dst, "93.184.216.34")
        self.assertEqual(decoded.ip_proto, 47)
        self.assertEqual(len(decoded.layers), 2)

    def test_ipv6_icmpv6_fallback(self):
        payload = bytes([128, 0, 0, 0, 0, 1, 0, 1])
        frame = ethernet(ethertype=0x86DD, payload=ipv6(
            payload=payload, src="2001:db8::1", dst="2001:db8::2",
            next_header=58, hop_limit=64, flow=0x42,
        ))
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "IPv6(nh=58)")
        self.assertEqual(decoded.src, "2001:db8::1")  # без скобок: это не TCP/UDP
        self.assertEqual(decoded.dst, "2001:db8::2")
        self.assertEqual(decoded.info, "")
        self.assertEqual(decoded.ip_version, 6)
        self.assertEqual(decoded.ip_proto, 58)
        self.assertEqual(decoded.src_port, None)
        self.assertEqual(len(decoded.layers), 2)
        self.assertIn("flow_label=0x00042", decoded.layers[1])
        self.assertEqual(format_packet("eth0", SAMPLE_NS, frame, decoded).splitlines()[0], (
            "21:52:01.483920 eth0 IPv6(nh=58) 2001:db8::1 > 2001:db8::2 62"
        ))

    def test_ipv4_non_first_fragment_not_parsed_as_udp(self):
        fake_transport = udp(sport=12345, dport=53, payload=b"not-really-udp", checksum=0x5555)
        frame = ethernet(payload=ipv4(
            payload=fake_transport, proto=17, flags=0x2000, frag=185, checksum=0x7777,
        ))
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "IPv4(proto=17)")
        self.assertEqual(decoded.src, "192.168.1.10")
        self.assertEqual(decoded.dst, "93.184.216.34")
        self.assertEqual(decoded.info, "")
        self.assertEqual(decoded.src_port, None)
        self.assertEqual(decoded.dst_port, None)
        self.assertEqual(decoded.ip_proto, 17)
        self.assertEqual(len(decoded.layers), 2)
        self.assertIn("flags=MF frag=185", decoded.layers[1])

    def test_first_fragment_can_still_have_transport_header(self):
        segment = tcp(sport=44444, dport=80, flags=0x02)
        frame = ethernet(payload=ipv4(payload=segment, proto=6, flags=0x2000, frag=0))
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "TCP")
        self.assertEqual(decoded.src, "192.168.1.10:44444")
        self.assertEqual(decoded.dst, "93.184.216.34:80")
        self.assertIn("flags=MF frag=0", decoded.layers[1])

    def test_ipv6_extension_header_not_parsed_as_tcp(self):
        # next_header=0 (Hop-by-Hop) — расширенные заголовки не разбираем.
        frame = ethernet(ethertype=0x86DD, payload=ipv6(
            payload=tcp(), next_header=0, hop_limit=64, flow=0,
        ))
        decoded = decode_frame(frame)
        self.assertEqual(decoded.proto, "IPv6(nh=0)")
        self.assertEqual(decoded.src, "2001:db8::1")
        self.assertEqual(decoded.dst, "2001:db8::2")
        self.assertEqual(decoded.src_port, None)
        self.assertEqual(decoded.ip_proto, 0)
        self.assertEqual(len(decoded.layers), 2)

    def test_malformed_ipv4_and_tcp_do_not_crash(self):
        # Неверная версия и слишком маленький IHL: разбор останавливается на L2.
        self.assertEqual(decode_frame(ethernet(payload=ipv4(payload=tcp(), version=6))).proto,
                         "ETH(type=0x0800)")
        self.assertEqual(decode_frame(ethernet(payload=ipv4(payload=tcp(), ihl=4))).proto,
                         "ETH(type=0x0800)")
        # IHL обещает 60 байт заголовка, а в кадре только 20+20.
        frame = bytearray(ethernet(payload=ipv4(payload=tcp())))
        frame[14] = 0x4F  # version=4, ihl=15
        self.assertEqual(decode_frame(bytes(frame)).proto, "ETH(type=0x0800)")

        # total_len меньше длины самого IPv4-заголовка.
        decoded = decode_frame(ethernet(payload=ipv4(payload=tcp(), total_len=10)))
        self.assertEqual(decoded.proto, "IPv4(proto=6)")
        self.assertEqual(decoded.src_port, None)
        self.assertEqual(len(decoded.layers), 2)

        # Некорректный data offset TCP: меньше 20 или больше доступного.
        for offset in (0, 4, 15):
            decoded = decode_frame(ethernet(payload=ipv4(payload=tcp(data_offset=offset))))
            self.assertEqual(decoded.proto, "IPv4(proto=6)", offset)
            self.assertEqual(decoded.src, "192.168.1.10")
            self.assertEqual(decoded.dst, "93.184.216.34")
            self.assertEqual(decoded.info, "")
            self.assertEqual(decoded.src_port, None)
            self.assertEqual(len(decoded.layers), 2)

        # UDP-заголовок короче 8 байт.
        decoded = decode_frame(ethernet(payload=ipv4(payload=udp(payload=b"abcdefg")[:7], proto=17)))
        self.assertEqual(decoded.proto, "IPv4(proto=17)")
        self.assertEqual(decoded.src_port, None)

        # IPv6 с неверной версией и с обрезанным TCP/UDP.
        self.assertEqual(decode_frame(ethernet(ethertype=0x86DD, payload=ipv6(payload=tcp(), version=4))).proto,
                         "ETH(type=0x86dd)")
        for nh, segment in ((6, tcp()[:19]), (17, udp()[:7])):
            decoded = decode_frame(ethernet(ethertype=0x86DD, payload=ipv6(payload=segment, next_header=nh)))
            self.assertEqual(decoded.proto, "IPv6(nh={})".format(nh))
            self.assertEqual(decoded.src, "2001:db8::1")
            self.assertEqual(decoded.src_port, None)
            self.assertEqual(len(decoded.layers), 2)

    def test_every_prefix_of_valid_frames_is_safe(self):
        originals = [
            sample_tcp_syn_frame(),
            ethernet(ethertype=0x86DD, payload=ipv6(payload=udp(payload=b"hello"))),
            ethernet(payload=b"\x00" * 28, ethertype=0x0806),
        ]
        for frame in originals:
            for cut in range(len(frame) + 1):
                part = frame[:cut]
                decoded = decode_frame(part)
                self.assertTrue(decoded.proto)
                text = format_packet("lo", SAMPLE_NS, part, decoded, verbose=True, hexdump=True)
                self.assertTrue(text.endswith("\n"))

    def test_random_fuzz_never_raises(self):
        rng = random.Random(20261219)
        for ethertype in (0x0800, 0x86DD, 0x0806, 0x8100, 0x88B5):
            for length in range(0, 96):
                payload = bytes(rng.getrandbits(8) for _ in range(length))
                frame = ethernet(payload=payload, ethertype=ethertype)
                decoded = decode_frame(frame)
                self.assertTrue(decoded.proto)
                format_packet("lo", SAMPLE_NS, frame, decoded, verbose=True, hexdump=True)
        for _ in range(300):
            raw = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 180)))
            decoded = decode_frame(raw)
            format_packet("lo", SAMPLE_NS, raw, decoded, verbose=True, hexdump=True)

    def test_decode_never_returns_non_string_fields(self):
        for raw in (b"", b"\xff" * 13, b"\xff" * 14, b"\xff" * 60, sample_tcp_syn_frame()):
            decoded = decode_frame(raw)
            for field in ("proto", "src", "dst", "info"):
                self.assertIsInstance(getattr(decoded, field), str)
            for layer in decoded.layers:
                self.assertIsInstance(layer, str)
                self.assertNotIn("\n", layer)


if __name__ == "__main__":
    unittest.main()
