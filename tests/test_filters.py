# -*- coding: utf-8 -*-
"""Unit-тесты SimpleFilter и собственного парсера выражений tcpdump-стиля."""

from __future__ import annotations

import ipaddress
import unittest

from tests.builders import ethernet, ipv4, ipv6, tcp, udp
from snifferlib.filters import FilterError, SimpleFilter, parse_filter
from snifferlib.packet import decode_frame


def tcp4_frame(src="10.0.0.1", dst="10.0.0.2", sport=12345, dport=443, flags=0x02):
    return ethernet(payload=ipv4(
        src=src, dst=dst, proto=6,
        payload=tcp(sport=sport, dport=dport, flags=flags),
    ))


def udp4_frame(src="192.168.1.5", dst="8.8.8.8", sport=53000, dport=53):
    return ethernet(payload=ipv4(
        src=src, dst=dst, proto=17,
        payload=udp(sport=sport, dport=dport, payload=b"data"),
    ))


def tcp6_frame(src="2001:db8::1", dst="2001:db8::2", sport=1111, dport=80, flags=0x02):
    return ethernet(ethertype=0x86DD, payload=ipv6(
        src=src, dst=dst, next_header=6, flow=0,
        payload=tcp(sport=sport, dport=dport, flags=flags),
    ))


def udp6_frame(src="2001:db8:abcd::10", dst="2001:db8:abcd::20", sport=50000, dport=53):
    return ethernet(ethertype=0x86DD, payload=ipv6(
        src=src, dst=dst, next_header=17, flow=0,
        payload=udp(sport=sport, dport=dport, payload=b"data6"),
    ))


def make_packets():
    return {
        "tcp4_443": tcp4_frame(),  # 10.0.0.1:12345 -> 10.0.0.2:443
        "tcp4_80": tcp4_frame(src="10.0.0.3", dst="10.0.0.2", sport=40000, dport=80),
        "tcp4_22": tcp4_frame(src="172.16.0.5", dst="10.0.0.2", sport=40001, dport=22),
        "tcp6_80": tcp6_frame(),  # 2001:db8::1:1111 -> 2001:db8::2:80
        "tcp6_443": tcp6_frame(
            src="2001:db8:abcd::10", dst="2001:db8:abcd::20", sport=443, dport=55555
        ),
        "udp4_dns": udp4_frame(),  # 192.168.1.5:53000 -> 8.8.8.8:53
        "udp4_ntp": udp4_frame(src="10.0.0.9", dst="172.16.0.9", sport=123, dport=123),
        "udp6_dns": udp6_frame(),
        # У ICMP в payload лежат байты, похожие на порты 12345/443:
        # примитив port не должен их принимать за транспортный заголовок.
        "icmp4": ethernet(payload=ipv4(
            src="10.0.0.1", dst="10.0.0.2", proto=1, flags=0,
            payload=udp(sport=12345, dport=443, payload=b"fake"),
        )),
        # Не первый фрагмент: proto=6 есть, TCP-заголовка/портов нет.
        "frag_tcp": ethernet(payload=ipv4(
            src="10.0.0.1", dst="10.0.0.2", proto=6, flags=0x2000, frag=185,
            payload=tcp(sport=44444, dport=443),
        )),
        "arp": ethernet(payload=b"\x00" * 28, ethertype=0x0806,
                        dst="ff:ff:ff:ff:ff:ff", src="52:54:00:12:34:56"),
    }


PACKETS = make_packets()
DECODED = {name: decode_frame(raw) for name, raw in PACKETS.items()}
ALL = set(PACKETS)

TCP = {"tcp4_443", "tcp4_80", "tcp4_22", "tcp6_80", "tcp6_443", "frag_tcp"}
UDP = {"udp4_dns", "udp4_ntp", "udp6_dns"}
IP4 = {"tcp4_443", "tcp4_80", "tcp4_22", "udp4_dns", "udp4_ntp", "icmp4", "frag_tcp"}
IP6 = {"tcp6_80", "tcp6_443", "udp6_dns"}
HOST10_0_0_1 = {"tcp4_443", "icmp4", "frag_tcp"}
HOST10_0_0_2 = {"tcp4_443", "tcp4_80", "tcp4_22", "icmp4", "frag_tcp"}
HOST_8_8_8_8 = {"udp4_dns"}
HOST6_FIRST = {"tcp6_80"}
HOST6_ABCD = {"tcp6_443", "udp6_dns"}
PORT443 = {"tcp4_443", "tcp6_443"}
PORT53 = {"udp4_dns", "udp6_dns"}


class ExpressionMatchingTest(unittest.TestCase):
    def assertMatches(self, expression, expected, msg=None):
        expected = set(expected)
        try:
            node = parse_filter(expression)
        except FilterError as exc:
            self.fail("выражение {!r} не разобралось: {}".format(expression, exc))
        actual = {name for name, packet in DECODED.items() if node.matches(packet)}
        self.assertEqual(
            actual, expected,
            msg or "выражение {!r}\nлишние: {}\nне найдены: {}".format(
                expression, sorted(actual - expected), sorted(expected - actual)
            ),
        )

    def test_protocol_primitives(self):
        self.assertMatches("tcp", TCP)
        self.assertMatches("udp", UDP)
        self.assertMatches("ip", IP4)
        self.assertMatches("ip6", IP6)
        self.assertMatches("ip and not tcp and not udp", {"icmp4"})
        self.assertMatches("tcp or udp", TCP | UDP)
        # tcp/udp — это проверка номера протокола IP, поэтому последующий
        # фрагмент с proto=6 совпадает с tcp (как в BPF tcpdump).
        self.assertIn("frag_tcp", TCP)

    def test_host_and_src_dst_host(self):
        self.assertMatches("host 10.0.0.1", HOST10_0_0_1)
        self.assertMatches("host 10.0.0.2", HOST10_0_0_2)
        self.assertMatches("src host 10.0.0.1", HOST10_0_0_1)
        self.assertMatches("dst host 10.0.0.1", set())
        self.assertMatches("dst host 10.0.0.2", HOST10_0_0_2)
        self.assertMatches("src host 172.16.0.5", {"tcp4_22"})
        self.assertMatches("dst host 172.16.0.9", {"udp4_ntp"})
        self.assertMatches("host 192.168.1.5", {"udp4_dns"})
        self.assertMatches("host 8.8.8.8", HOST_8_8_8_8)
        self.assertMatches("host 1.2.3.4", set())
        # IPv4-примитив host не совпадает с IPv6 и наоборот.
        self.assertMatches("host 2001:db8::1", HOST6_FIRST)
        self.assertMatches("host 2001:0db8:0000:0000:0000:0000:0000:0002", HOST6_FIRST)
        self.assertMatches("src host 2001:db8:abcd::10", HOST6_ABCD)
        self.assertMatches("dst host 2001:db8:abcd::20", HOST6_ABCD)
        self.assertMatches("host 2001:db8:abcd::99", set())
        self.assertMatches("host 10.0.0.1 and ip6", set())
        # ARP не имеет IP-полей и не совпадает с host.
        self.assertNotIn("arp", HOST10_0_0_1)

    def test_net_and_src_dst_net(self):
        NET10 = {"tcp4_443", "tcp4_80", "tcp4_22", "udp4_ntp", "icmp4", "frag_tcp"}
        self.assertMatches("net 10.0.0.0/24", NET10)
        self.assertMatches("src net 10.0.0.0/24", {"tcp4_443", "tcp4_80", "icmp4", "frag_tcp", "udp4_ntp"})
        self.assertMatches("dst net 10.0.0.0/24", {"tcp4_443", "tcp4_80", "tcp4_22", "icmp4", "frag_tcp"})
        self.assertMatches("net 10.0.0.1/8", NET10)  # strict=False: биты хоста допустимы
        self.assertMatches("net 192.168.1.0/24", {"udp4_dns"})
        self.assertMatches("src net 192.168.1.0/24", {"udp4_dns"})
        self.assertMatches("dst net 192.168.1.0/24", set())
        self.assertMatches("net 172.16.0.0/16", {"tcp4_22", "udp4_ntp"})
        self.assertMatches("net 8.8.8.0/24", {"udp4_dns"})
        # IPv6-сети.
        self.assertMatches("net 2001:db8::/32", IP6)
        self.assertMatches("net 2001:db8::/64", {"tcp6_80"})
        self.assertMatches("net 2001:db8:abcd::/48", HOST6_ABCD)
        self.assertMatches("src net 2001:db8:abcd::/48", HOST6_ABCD)
        self.assertMatches("dst net 2001:db8:abcd::/48", HOST6_ABCD)
        self.assertMatches("net 2001:db8:abcd::/64", HOST6_ABCD)
        self.assertMatches("net 10.0.0.0/24 and net 172.16.0.0/16", {"tcp4_22", "udp4_ntp"})
        # В /30 попадают .0-.3, поэтому из NET10 остаётся только udp4_ntp
        # (его 10.0.0.9 не входит в /30).
        self.assertMatches("net 10.0.0.0/24 and not net 10.0.0.0/30", {"udp4_ntp"})

    def test_port_and_src_dst_port(self):
        self.assertMatches("port 443", PORT443)
        self.assertMatches("src port 443", {"tcp6_443"})
        self.assertMatches("dst port 443", {"tcp4_443"})
        self.assertMatches("port 53", PORT53)
        self.assertMatches("dst port 53", PORT53)
        self.assertMatches("src port 53000", {"udp4_dns"})
        self.assertMatches("src port 50000", {"udp6_dns"})
        self.assertMatches("port 80", {"tcp4_80", "tcp6_80"})
        self.assertMatches("port 22", {"tcp4_22"})
        self.assertMatches("port 123", {"udp4_ntp"})
        self.assertMatches("port 40000", {"tcp4_80"})
        self.assertMatches("dst port 55555", {"tcp6_443"})
        self.assertMatches("port 65535", set())
        self.assertMatches("port 0", set())
        # ICMP-полезная нагрузка не считается портами, даже если байты совпали.
        self.assertMatches("port 12345", {"tcp4_443"})
        self.assertNotIn("icmp4", {n for n in ALL if parse_filter("port 443").matches(DECODED[n])})
        # У последующего фрагмента портов нет.
        self.assertNotIn("frag_tcp", {n for n in ALL if parse_filter("port 443").matches(DECODED[n])})
        self.assertMatches("tcp and port 443", PORT443)
        self.assertMatches("udp and port 443", set())
        self.assertMatches("udp and port 53", PORT53)
        self.assertMatches("ip6 and port 53", {"udp6_dns"})

    def test_boolean_precedence_and_parentheses(self):
        self.assertMatches("tcp and not port 443",
                           {"tcp4_80", "tcp4_22", "tcp6_80", "frag_tcp"})
        self.assertMatches("not tcp", ALL - TCP)
        self.assertMatches("not udp", ALL - UDP)
        self.assertMatches("not (tcp or udp)", {"icmp4", "arp"})
        self.assertMatches("not not tcp", TCP)
        self.assertMatches("not tcp and ip", {"udp4_dns", "udp4_ntp", "icmp4"})
        # and связывает сильнее or: A and B or C and D == (A and B) or (C and D).
        self.assertMatches("tcp and port 443 or udp and port 53",
                           PORT443 | PORT53)
        # tcp or (udp and port 53), а не (tcp or udp) and port 53.
        self.assertMatches("tcp or udp and port 53", TCP | PORT53)
        # not выше and: (not tcp) and udp.
        self.assertMatches("not tcp and udp", UDP)
        # host 10.0.0.1 or (host 8.8.8.8 and udp)
        self.assertMatches("host 10.0.0.1 or host 8.8.8.8 and udp",
                           HOST10_0_0_1 | HOST_8_8_8_8)
        self.assertMatches("(host 10.0.0.1 or host 8.8.8.8) and udp", {"udp4_dns"})
        self.assertMatches("ip and not host 10.0.0.1",
                           {"tcp4_80", "tcp4_22", "udp4_dns", "udp4_ntp"})
        self.assertMatches("tcp and (port 80 or port 443) and not host 10.0.0.1",
                           {"tcp4_80", "tcp6_80", "tcp6_443"})
        self.assertMatches("(tcp or udp) and (port 53 or port 80)",
                           {"udp4_dns", "udp6_dns", "tcp4_80", "tcp6_80"})
        self.assertMatches("not (port 80 or port 443) and ip",
                           {"tcp4_22", "udp4_dns", "udp4_ntp", "icmp4", "frag_tcp"})
        self.assertMatches("((((tcp))))", TCP)

    def test_case_insensitive_whitespace_and_attached_parentheses(self):
        self.assertMatches("TCP", TCP)
        self.assertMatches("TCP AND (DST PORT 443 OR HOST 8.8.8.8)", {"tcp4_443"})
        self.assertMatches("tCp AnD pOrT 80", {"tcp4_80", "tcp6_80"})
        self.assertMatches("Ip6 AnD Not Tcp", {"udp6_dns"})
        self.assertMatches("tcp and(port 80 or port 443)", {"tcp4_80", "tcp4_443", "tcp6_80", "tcp6_443"})
        self.assertMatches("not(host 10.0.0.1)", ALL - HOST10_0_0_1)
        self.assertMatches("  tcp\tand\n(\nport 80\r\nor port 443\n)", {"tcp4_80", "tcp4_443", "tcp6_80", "tcp6_443"})
        self.assertMatches("(tcp)and(port 80)", {"tcp4_80", "tcp6_80"})

    def test_empty_expression_matches_everything(self):
        for text in ("", "   ", "\t\n"):
            node = parse_filter(text)
            self.assertTrue(all(node.matches(packet) for packet in DECODED.values()))

    def test_ipv6_host_text_variants(self):
        # Проверка, что host сравнивает именно IP, а не строки: другая запись
        # того же IPv6-адреса должна совпадать.
        self.assertMatches("src host 2001:0DB8:0000:0000:0000:0000:0000:0001", {"tcp6_80"})
        self.assertMatches("host 8.8.8.8", HOST_8_8_8_8)


class InvalidExpressionTest(unittest.TestCase):
    def test_invalid_expressions_raise_filter_error(self):
        invalid = [
            "tcp and", "or tcp", "tcp udp", "(tcp", "tcp)", "()", "((tcp)",
            "host", "host not-an-ip", "host 999.1.1.1", "host 1.2.3",
            "net", "net 10.0.0.0", "net 10.0.0.0/33", "net 2001:db8::/129",
            "net not-a-net/24",
            "port", "port -1", "port 65536", "port abc", "port 1.5", "port 80x",
            "src", "dst", "src tcp", "dst ip", "src host", "dst net", "port and tcp",
            "tcp port 80", "udp src port 53", "ip6 host ::1",
            "foo", "foo 80", "tcp and or udp", "not", "not and", "and",
            "tcp and udp)", "tcp or", "port 80 port 81", "host 1.2.3.4 extra",
            "tcp (port 80)", "(tcp or udp", "tcp and ()", "not ()",
            "port tcp", "host port", "src dst host 1.2.3.4",
        ]
        for text in invalid:
            with self.subTest(expression=text):
                with self.assertRaises(FilterError):
                    parse_filter(text)

    def test_error_does_not_leak_other_exception_types(self):
        for text in ("host " + "9" * 500, "port " + "9" * 500, "((((((" * 50,
                     "not " * 3000 + "tcp"):
            with self.subTest(length=len(text)):
                with self.assertRaises(FilterError):
                    parse_filter(text)

    def test_non_string_rejected(self):
        for something in (None, 123, b"tcp"):
            with self.assertRaises(FilterError):
                parse_filter(something)  # type: ignore[arg-type]


class SimpleFilterTest(unittest.TestCase):
    def _actual(self, **kwargs):
        flt = SimpleFilter(**kwargs)
        return {name for name, packet in DECODED.items() if flt.matches(packet)}

    def test_empty_matches_all(self):
        self.assertEqual(self._actual(), ALL)

    def test_proto(self):
        self.assertEqual(self._actual(proto="tcp"), TCP)
        self.assertEqual(self._actual(proto="udp"), UDP)
        self.assertNotIn("icmp4", self._actual(proto="tcp"))
        self.assertNotIn("arp", self._actual(proto="udp"))

    def test_host(self):
        addr = ipaddress.ip_address("10.0.0.1")
        self.assertEqual(self._actual(host=addr), HOST10_0_0_1)
        self.assertEqual(self._actual(host=ipaddress.ip_address("2001:db8:abcd::10")), HOST6_ABCD)
        self.assertEqual(self._actual(host=ipaddress.ip_address("1.2.3.4")), set())
        self.assertEqual(self._actual(host=ipaddress.ip_address("::1")), set())

    def test_port(self):
        self.assertEqual(self._actual(port=443), PORT443)
        self.assertEqual(self._actual(port=53), PORT53)
        self.assertEqual(self._actual(port=80), {"tcp4_80", "tcp6_80"})
        self.assertEqual(self._actual(port=12345), {"tcp4_443"})
        self.assertEqual(self._actual(port=65000), set())
        # ICMP с "похожими" байтами и фрагмент без портов не совпадают.
        self.assertNotIn("icmp4", self._actual(port=443))
        self.assertNotIn("frag_tcp", self._actual(port=443))

    def test_and_combination(self):
        self.assertEqual(self._actual(proto="tcp", port=443), PORT443)
        self.assertEqual(self._actual(proto="udp", port=53), PORT53)
        self.assertEqual(self._actual(proto="tcp", port=53), set())
        self.assertEqual(self._actual(proto="tcp", host=ipaddress.ip_address("10.0.0.1"), port=443),
                         {"tcp4_443"})
        self.assertEqual(self._actual(proto="udp", host=ipaddress.ip_address("8.8.8.8"), port=53),
                         {"udp4_dns"})
        self.assertEqual(self._actual(proto="udp", host=ipaddress.ip_address("2001:db8:abcd::10"), port=53),
                         {"udp6_dns"})
        self.assertEqual(self._actual(proto="tcp", host=ipaddress.ip_address("2001:db8:abcd::10"), port=443),
                         {"tcp6_443"})
        self.assertEqual(self._actual(host=ipaddress.ip_address("10.0.0.2"), port=80),
                         {"tcp4_80"})
        self.assertEqual(self._actual(host=ipaddress.ip_address("127.0.0.1")), set())


if __name__ == "__main__":
    unittest.main()
