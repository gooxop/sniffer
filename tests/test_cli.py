# -*- coding: utf-8 -*-
"""Тесты CLI и главного цикла: опции, -c, фильтры, pcap, ошибки, help."""

from __future__ import annotations

import contextlib
import io
import ipaddress
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.builders import ethernet, ipv4, ipv6, tcp, udp
from tests.test_packet import SAMPLE_NS, sample_tcp_syn_frame
from tests.test_pcapfile import parse_pcap, read_file
from snifferlib import __version__
from snifferlib import cli as cli_module
from snifferlib.capture import CapturedPacket, CaptureError, InterfaceDescription
from snifferlib.packet import decode_frame, format_packet

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCHER = os.path.join(PROJECT_ROOT, "sniffer.py")


def build_frames():
    icmp = ethernet(payload=ipv4(
        src="10.0.0.1", dst="10.0.0.2", proto=1, flags=0, payload=b"\x08\x00\x00\x00",
    ))
    tcp1 = sample_tcp_syn_frame()  # 192.168.1.10:51544 -> 93.184.216.34:443 [S]
    udp4 = ethernet(payload=ipv4(
        src="192.168.1.5", dst="8.8.8.8", proto=17,
        payload=udp(sport=53000, dport=53, payload=b"dns-query"),
    ))
    tcp2 = ethernet(payload=ipv4(
        src="10.1.1.1", dst="10.2.2.2", proto=6,
        payload=tcp(sport=12345, dport=443, seq=10, ack=20, flags=0x18, window=777, checksum=0xCAFE),
    ))
    tcp3 = ethernet(payload=ipv4(
        src="10.3.3.3", dst="10.4.4.4", proto=6,
        payload=tcp(sport=22222, dport=80, flags=0x10, ack=1, window=1, checksum=0x0001),
    ))
    udp6 = ethernet(ethertype=0x86DD, payload=ipv6(
        src="2001:db8::1", dst="2001:db8::2", next_header=17, flow=0x42,
        payload=udp(sport=53, dport=41000, payload=b"v6", checksum=0x1111),
    ))
    return [icmp, tcp1, udp4, tcp2, tcp3, udp6]


FRAMES = build_frames()
CAPTURED = [
    CapturedPacket(
        timestamp_ns=SAMPLE_NS + index * 1_000_000,
        interface="fake0",
        data=frame,
        wire_len=len(frame),
    )
    for index, frame in enumerate(FRAMES)
]


class FakeSource:
    def __init__(self, items):
        self.items = list(items)
        self.iterated = 0
        self.closed = False

    def packets(self, stop_event):
        try:
            for item in self.items:
                if stop_event.is_set():
                    return
                self.iterated += 1
                yield item
        finally:
            self.closed = True

    def close(self):
        self.closed = True


def run_main(argv, fake):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with mock.patch.object(cli_module, "create_capture", return_value=fake) as patched:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli_module.main(argv)
    return code, stdout.getvalue(), stderr.getvalue(), patched


def block_for(captured, verbose=False, hexdump=False):
    return format_packet(
        captured.interface, captured.timestamp_ns, captured.data,
        decode_frame(captured.data), verbose=verbose, hexdump=hexdump,
        wire_len=captured.wire_len,
    )


class MainPipelineTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sniffer-cli-test-")
        self.addCleanup(self._tmp.cleanup)
        self.pcap_path = os.path.join(self._tmp.name, "out.pcap")

    def test_full_pipeline_count_filters_verbose_hexdump_pcap(self):
        fake = FakeSource(CAPTURED)
        argv = [
            "-i", "fake0", "-c", "2", "--proto", "tcp", "--port", "443",
            "-w", self.pcap_path,
            "tcp", "and", "(", "dst", "host", "93.184.216.34",
            "or", "dst", "host", "10.2.2.2", ")",
            "-v", "-x",
        ]
        code, out, err, patched = run_main(argv, fake)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        patched.assert_called_once_with(["fake0"])
        # Приняты только tcp1 и tcp2; -c 2 остановил чтение после tcp2.
        self.assertEqual(fake.iterated, 4)
        self.assertTrue(fake.closed)
        expected = block_for(CAPTURED[1], verbose=True, hexdump=True)
        expected += block_for(CAPTURED[3], verbose=True, hexdump=True)
        self.assertEqual(out, expected)
        self.assertIn("TCP 192.168.1.10:51544 > 93.184.216.34:443 74 [S]", out)
        self.assertIn("TCP 10.1.1.1:12345 > 10.2.2.2:443", out)
        self.assertIn("[P.]", out)
        self.assertIn("    Ethernet:", out)
        self.assertIn("    IPv4:", out)
        self.assertIn("    TCP:", out)
        self.assertIn("0000  ", out)

        raw = read_file(self.pcap_path)
        header, records = parse_pcap(raw)
        self.assertEqual(header, (0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        self.assertEqual(len(records), 2)
        for record, captured in zip(records, [CAPTURED[1], CAPTURED[3]]):
            sec, usec, incl_len, orig_len, data = record
            self.assertEqual(sec, captured.timestamp_ns // 1_000_000_000)
            self.assertEqual(usec, (captured.timestamp_ns % 1_000_000_000) // 1000)
            self.assertEqual(incl_len, orig_len)
            self.assertEqual(incl_len, len(captured.data))
            self.assertEqual(data, captured.data)
        self.assertEqual(len(raw), 24 + sum(16 + len(c.data) for c in [CAPTURED[1], CAPTURED[3]]))

    def test_count_counts_only_accepted_packets(self):
        fake = FakeSource(CAPTURED)
        code, out, err, _patched = run_main(
            ["-i", "fake0", "-c", "1", "--host", "8.8.8.8"], fake
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        # icmp и tcp1 не подошли; udp4 — первый подходящий, на нём же остановка.
        self.assertEqual(fake.iterated, 3)
        self.assertEqual(out, block_for(CAPTURED[2]))
        self.assertTrue(fake.closed)

        fake2 = FakeSource(CAPTURED)
        code, out, err, _ = run_main(
            ["-i", "fake0", "-c", "2", "--proto", "tcp", "--port", "443"], fake2
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, block_for(CAPTURED[1]) + block_for(CAPTURED[3]))
        self.assertEqual(fake2.iterated, 4)
        self.assertTrue(fake2.closed)

    def test_without_count_processes_all_and_combines_simple_and_expression(self):
        fake = FakeSource(CAPTURED)
        code, out, err, _ = run_main(
            ["-i", "fake0", "--proto", "udp", "--host", "8.8.8.8", "--port", "53",
             "-w", self.pcap_path, "dst", "port", "53", "and", "not", "src", "host", "8.8.6.6"],
            fake,
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(fake.iterated, len(CAPTURED))
        self.assertTrue(fake.closed)
        # Подходит только IPv4 UDP 192.168.1.5:53000 -> 8.8.8.8:53.
        self.assertEqual(out, block_for(CAPTURED[2]))
        _, records = parse_pcap(read_file(self.pcap_path))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][4], CAPTURED[2].data)

    def test_expression_not_matching_rejects_packet_with_matching_simple_options(self):
        fake = FakeSource(CAPTURED)
        code, out, err, _ = run_main(
            ["-i", "fake0", "--proto", "tcp", "port", "9999"], fake
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertEqual(err, "")
        self.assertEqual(fake.iterated, len(CAPTURED))

    def test_no_write_does_not_create_file_and_output_is_only_summaries(self):
        fake = FakeSource(CAPTURED[:3])
        code, out, err, _ = run_main(["-i", "fake0", "--proto", "udp"], fake)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, block_for(CAPTURED[2]))
        self.assertEqual(len(out.splitlines()), 1)
        self.assertEqual(os.listdir(self._tmp.name), [])

    def test_empty_source_exits_cleanly_and_writes_valid_empty_pcap(self):
        fake = FakeSource([])
        code, out, err, _ = run_main(["-i", "fake0", "-w", self.pcap_path], fake)
        self.assertEqual((code, out, err), (0, "", ""))
        self.assertTrue(fake.closed)
        header, records = parse_pcap(read_file(self.pcap_path))
        self.assertEqual(header[6], 1)
        self.assertEqual(records, [])
        self.assertEqual(len(read_file(self.pcap_path)), 24)


class MainErrorHandlingTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sniffer-cli-err-")
        self.addCleanup(self._tmp.cleanup)

    def test_capture_error_returns_one_and_prints_to_stderr(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(cli_module, "create_capture", side_effect=CaptureError("тестовая ошибка захвата")):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli_module.main(["-i", "fake0"])
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "sniffer: тестовая ошибка захвата\n")

    def test_capture_oserror_returns_one(self):
        with mock.patch.object(cli_module, "create_capture", side_effect=OSError("нет доступа")):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = cli_module.main(["-i", "fake0"])
        self.assertEqual(code, 1)
        self.assertIn("sniffer: нет доступа", err.getvalue())

    def test_bad_write_path_closes_source(self):
        fake = FakeSource(CAPTURED)
        bad = os.path.join(self._tmp.name, "missing-dir", "x.pcap")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(cli_module, "create_capture", return_value=fake) as patched:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli_module.main(["-i", "fake0", "-w", bad])
        self.assertEqual(code, 1)
        patched.assert_called_once()
        self.assertTrue(fake.closed)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("sniffer:", stderr.getvalue())
        self.assertIn("pcap-файл", stderr.getvalue())

    def test_write_error_midstream_returns_one_and_closes_resources(self):
        class BrokenWriter:
            instances = []

            def __init__(self, path):
                self.closed = False
                self.calls = 0
                BrokenWriter.instances.append(self)

            def write_packet(self, timestamp_ns, frame, wire_len=None):
                self.calls += 1
                if self.calls == 2:
                    raise OSError("диск переполнен")

            def close(self):
                self.closed = True

        fake = FakeSource(CAPTURED)
        stderr = io.StringIO()
        with mock.patch.object(cli_module, "create_capture", return_value=fake), \
                mock.patch.object(cli_module, "PcapWriter", BrokenWriter):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                code = cli_module.main(["-i", "fake0", "-w", "ignored.pcap", "--proto", "tcp", "--port", "443"])
        self.assertEqual(code, 1)
        self.assertIn("sniffer: диск переполнен", stderr.getvalue())
        self.assertTrue(fake.closed)
        self.assertTrue(BrokenWriter.instances[0].closed)

    def test_bad_expression_exits_before_capture(self):
        stderr = io.StringIO()
        with mock.patch.object(cli_module, "create_capture") as patched:
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as caught:
                    cli_module.main(["-i", "fake0", "tcp", "and"])
        self.assertEqual(caught.exception.code, 2)
        patched.assert_not_called()
        self.assertIn("ошибка в выражении фильтра", stderr.getvalue())

    def test_missing_interface_exits_before_capture(self):
        for argv in (["--proto", "tcp"], ["-c", "1"], ["tcp"], []):
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with mock.patch.object(cli_module, "create_capture") as patched:
                    with contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as caught:
                            cli_module.main(argv)
                self.assertEqual(caught.exception.code, 2)
                patched.assert_not_called()
                self.assertIn("необходимо указать", stderr.getvalue())

    def test_invalid_option_values_exit_two_before_capture(self):
        cases = [
            ["-i", "fake0", "-c", "0"],
            ["-i", "fake0", "-c", "-3"],
            ["-i", "fake0", "-c", "abc"],
            ["-i", "fake0", "-c", "1.5"],
            ["-i", "fake0", "--proto", "icmp"],
            ["-i", "fake0", "--proto", "tcp4"],
            ["-i", "fake0", "--port", "70000"],
            ["-i", "fake0", "--port=-1"],
            ["-i", "fake0", "--port", "abc"],
            ["-i", "fake0", "--host", "300.1.1.1"],
            ["-i", "fake0", "--host", "not-an-ip"],
            ["-i", "fake0", "--bogus"],
            ["-i", ""],
            ["-i", "   "],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with mock.patch.object(cli_module, "create_capture") as patched:
                    with contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as caught:
                            cli_module.main(argv)
                self.assertEqual(caught.exception.code, 2)
                patched.assert_not_called()
                self.assertNotEqual(stderr.getvalue().strip(), "")


class OptionsAndInterfaceListingTest(unittest.TestCase):
    def test_parser_accepts_intermixed_options_and_repeated_interfaces(self):
        parser = cli_module.build_parser()
        ns = parser.parse_intermixed_args([
            "tcp", "and", "port", "80",
            "-i", "eth0", "-i", "wlan0", "-w", "out.pcap", "-c", "5",
            "-vx", "--proto", "TCP", "--host", "::1", "--port", "443",
        ])
        self.assertEqual(ns.interfaces, ["eth0", "wlan0"])
        self.assertEqual(ns.expression, ["tcp", "and", "port", "80"])
        self.assertEqual(ns.write, "out.pcap")
        self.assertEqual(ns.count, 5)
        self.assertTrue(ns.verbose)
        self.assertTrue(ns.hexdump)
        self.assertEqual(ns.proto, "tcp")
        self.assertEqual(ns.host, ipaddress.ip_address("::1"))
        self.assertEqual(ns.port, 443)
        self.assertFalse(ns.list_interfaces)

        ns2 = parser.parse_intermixed_args([
            "-i", "lo", "--proto=UDP", "--port=53", "--host=127.0.0.1", "-w=dump.pcap"
        ])
        self.assertEqual(ns2.proto, "udp")
        self.assertEqual(ns2.port, 53)
        self.assertEqual(ns2.host, ipaddress.ip_address("127.0.0.1"))
        self.assertEqual(ns2.interfaces, ["lo"])

    def test_option_hosts_accepts_ipv6_scope_zone_and_compressed(self):
        parser = cli_module.build_parser()
        ns = parser.parse_intermixed_args(["-i", "lo", "--host", "fe80::1%eth0"])
        self.assertEqual(ns.host, ipaddress.ip_address("fe80::1"))
        ns = parser.parse_intermixed_args(["-i", "lo", "--host", "2001:0DB8::0001"])
        self.assertEqual(ns.host, ipaddress.ip_address("2001:db8::1"))
        ns = parser.parse_intermixed_args(["-i", "lo", "--port", "0"])
        self.assertEqual(ns.port, 0)

    def test_list_interfaces_output(self):
        items = [
            InterfaceDescription(name="lo", description="", device_name="lo"),
            InterfaceDescription(name="Wi-Fi", description="Intel Wireless", device_name=r"\Device\NPF_{X}"),
        ]
        stdout = io.StringIO()
        with mock.patch.object(cli_module, "list_interfaces", return_value=items):
            with contextlib.redirect_stdout(stdout):
                code = cli_module.main(["--list-interfaces"])
        self.assertEqual(code, 0)
        self.assertEqual(
            stdout.getvalue(),
            "lo\nWi-Fi\n    описание: Intel Wireless\n    устройство: \\Device\\NPF_{X}\n",
        )

    def test_list_interfaces_error(self):
        stderr = io.StringIO()
        with mock.patch.object(cli_module, "list_interfaces", side_effect=CaptureError("список недоступен")):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                code = cli_module.main(["--list-interfaces"])
        self.assertEqual(code, 1)
        self.assertEqual(stderr.getvalue(), "sniffer: список недоступен\n")


def run_subprocess(args):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, LAUNCHER] + args,
        cwd=PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=30,
    )


class LauncherSubprocessTest(unittest.TestCase):
    def test_help_lists_all_required_options(self):
        result = run_subprocess(["--help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage: sniffer [OPTIONS] -i IFACE [EXPRESSION]", result.stdout)
        for needle in ("-i IFACE", "-w FILE", "-c N", "-v", "-x", "--proto", "--host IP",
                       "--port PORT", "EXPRESSION", "tcp", "udp", "src", "dst", "host", "net", "port"):
            self.assertIn(needle, result.stdout)

    def test_version(self):
        result = run_subprocess(["--version"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "sniffer " + __version__)

    def test_missing_interface_returns_two(self):
        result = run_subprocess([])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("необходимо указать", result.stderr)

    def test_syntax_error_returns_two_without_trying_to_capture(self):
        result = run_subprocess(["-i", "lo", "tcp", "and"])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("ошибка в выражении фильтра", result.stderr)

    def test_invalid_values_return_two(self):
        for args in (["-i", "lo", "-c", "0"], ["-i", "lo", "--proto", "icmp"],
                     ["-i", "lo", "--port", "99999"], ["-i", "lo", "--unknown-option"]):
            with self.subTest(args=args):
                result = run_subprocess(args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotEqual(result.stderr, "")

    def test_nonexistent_interface_returns_one_with_stderr(self):
        result = run_subprocess(["-i", "nosuchif0", "-c", "1"])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.startswith("sniffer: "), result.stderr)
        self.assertIn("интерфейс", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()
