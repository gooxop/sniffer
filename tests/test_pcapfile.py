# -*- coding: utf-8 -*-
"""Unit-тесты самостоятельной записи классического pcap."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest

from snifferlib.pcapfile import PCAP_SNAPLEN, PcapWriter


def parse_pcap(raw):
    magic, major, minor, thiszone, sigfigs, snaplen, network = struct.unpack_from(
        "<IHHIIII", raw, 0
    )
    records = []
    offset = 24
    while offset < len(raw):
        sec, usec, incl_len, orig_len = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        data = raw[offset : offset + incl_len]
        offset += incl_len
        records.append((sec, usec, incl_len, orig_len, data))
    return (magic, major, minor, thiszone, sigfigs, snaplen, network), records


def read_file(path):
    with open(path, "rb") as stream:
        return stream.read()


class PcapWriterTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sniffer-pcap-test-")
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "dump.pcap")

    def test_empty_file_is_valid_classic_ethernet_pcap(self):
        writer = PcapWriter(self.path)
        writer.close()
        raw = read_file(self.path)
        self.assertEqual(len(raw), 24)
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        header, records = parse_pcap(raw)
        self.assertEqual(header, (0xA1B2C3D4, 2, 4, 0, 0, PCAP_SNAPLEN, 1))
        self.assertEqual(records, [])
        self.assertEqual(PCAP_SNAPLEN, 262144)

    def test_records_timestamps_lengths_and_flush_before_close(self):
        writer = PcapWriter(self.path)
        self.addCleanup(writer.close)
        frame1 = bytes(range(60))
        frame2 = b"\xaa\xbb\xcc" * 500 + b"\x01"
        ts1 = 1_700_000_000_123_456_789
        ts2 = 1_700_000_001_000_999_999
        writer.write_packet(ts1, frame1)
        self.assertEqual(writer.packets_written, 1)

        # Файл уже читается до close(): после каждого пакета был flush.
        partial = read_file(self.path)
        self.assertEqual(len(partial), 24 + 16 + len(frame1))
        header, records = parse_pcap(partial)
        self.assertEqual(header[6], 1)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][:4], (1_700_000_000, 123456, len(frame1), len(frame1)))
        self.assertEqual(records[0][4], frame1)

        writer.write_packet(ts2, frame2, wire_len=len(frame2) + 100)
        self.assertEqual(writer.packets_written, 2)
        before_close = read_file(self.path)
        self.assertEqual(len(before_close), 24 + 16 + len(frame1) + 16 + len(frame2))
        self.assertEqual(len(parse_pcap(before_close)[1]), 2)

        writer.close()
        writer.close()  # повторный close безопасен
        raw = read_file(self.path)
        header, records = parse_pcap(raw)
        self.assertEqual(header, (0xA1B2C3D4, 2, 4, 0, 0, PCAP_SNAPLEN, 1))
        self.assertEqual(len(records), 2)
        self.assertEqual(len(raw), 24 + 16 + len(frame1) + 16 + len(frame2))
        self.assertEqual(records[0], (1_700_000_000, 123456, 60, 60, frame1))
        self.assertEqual(records[1], (1_700_000_001, 999, len(frame2), len(frame2) + 100, frame2))
        with self.assertRaises(ValueError):
            writer.write_packet(ts1, b"x")

    def test_microseconds_are_truncated_not_rounded_and_stay_in_range(self):
        with PcapWriter(self.path) as writer:
            writer.write_packet(1_000_000_000, b"\x01")
            writer.write_packet(1_000_000_000 + 999_999_999, b"\x02")
            writer.write_packet(1_000_000_000 + 999_000, b"\x03")
        _, records = parse_pcap(read_file(self.path))
        self.assertEqual([(r[0], r[1]) for r in records],
                         [(1, 0), (1, 999999), (1, 999)])

    def test_overwrites_existing_file(self):
        with open(self.path, "wb") as stream:
            stream.write(b"X" * 10000)
        frame = b"\x11\x22\x33\x44"
        with PcapWriter(self.path) as writer:
            writer.write_packet(1_700_000_000_000_000_000, frame)
        _, records = parse_pcap(read_file(self.path))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][4], frame)

    def test_invalid_path_raises_oserror(self):
        bad = os.path.join(self._tmp.name, "no-such-directory", "dump.pcap")
        with self.assertRaises(OSError):
            PcapWriter(bad)

    def test_oversized_capture_rejected_without_corrupting_stream(self):
        with PcapWriter(self.path) as writer:
            writer.write_packet(1_700_000_000_000_000_000, b"ok")
            with self.assertRaises(ValueError):
                writer.write_packet(1_700_000_000_000_000_000, b"\x00" * (PCAP_SNAPLEN + 1))
            writer.write_packet(1_700_000_000_000_001_000, b"still-ok")
            self.assertEqual(writer.packets_written, 2)
        _, records = parse_pcap(read_file(self.path))
        self.assertEqual([r[4] for r in records], [b"ok", b"still-ok"])

    def test_record_header_is_network_neutral_little_endian(self):
        # Проверяем именно байты, которые увидит Wireshark/tcpdump.
        ts_ns = 0x01020304 * 1_000_000_000 + 0x050607 * 1000
        with PcapWriter(self.path) as writer:
            writer.write_packet(ts_ns, b"\xde\xad")
        raw = read_file(self.path)
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(raw[4:8], b"\x02\x00\x04\x00")
        self.assertEqual(raw[20:24], struct.pack("<I", 1))
        self.assertEqual(raw[24:40], struct.pack("<IIII", 0x01020304, 0x050607, 2, 2))
        self.assertEqual(raw[40:], b"\xde\xad")


if __name__ == "__main__":
    unittest.main()
