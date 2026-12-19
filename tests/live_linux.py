#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дымовые (live) проверки на настоящем Linux-интерфейсе lo.

Запуск (нужны root или CAP_NET_RAW):

    sudo python3 tests/live_linux.py

Скрипт сам запускает ../sniffer.py, генерирует локальный трафик и проверяет:
* захват AF_PACKET и отсутствие дублей loopback;
* -c N, -v, -x, -w;
* заголовки IPv4/IPv6/TCP/UDP, нотацию флагов, hex-дамп;
* классический pcap: заголовок, LINKTYPE_ETHERNET, времена и длины;
* штатное завершение по SIGINT (Ctrl+C) и полноту pcap-файла;
* совместную работу --proto/--host/--port.

Обычные unit-тесты не требуют root: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import errno
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from snifferlib.packet import (  # noqa: E402
    decode_frame,
    format_timestamp,
)

SNIFFER = os.path.join(ROOT, "sniffer.py")
_SUMMARY_RE = re.compile(r"^\d{2}:\d{2}:\d{2}\.\d{6} ")
_HEX_RE = re.compile(r"^[0-9a-f]{4}  ")


def _check(condition, message):
    if not condition:
        raise AssertionError(message)


def _pick_unused_port(family, socktype, host):
    sock = socket.socket(family, socktype)
    try:
        sock.bind((host, 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _read_pcap(path):
    with open(path, "rb") as stream:
        raw = stream.read()
    _check(len(raw) >= 24, "pcap короче глобального заголовка")
    _check(raw[:4] == b"\xd4\xc3\xb2\xa1", "неверный magic pcap (ожидался little-endian 0xa1b2c3d4)")
    magic, major, minor, thiszone, sigfigs, snaplen, network = struct.unpack_from(
        "<IHHIIII", raw, 0
    )
    _check(magic == 0xA1B2C3D4, "magic != 0xa1b2c3d4")
    _check((major, minor) == (2, 4), "версия pcap не 2.4")
    _check(thiszone == 0 and sigfigs == 0, "thiszone/sigfigs должны быть нулевыми")
    _check(network == 1, "network != LINKTYPE_ETHERNET (1)")
    _check(snaplen >= 65535, "слишком маленький snaplen")
    records = []
    pos = 24
    while pos < len(raw):
        _check(pos + 16 <= len(raw), "оборванный заголовок записи pcap")
        sec, usec, incl_len, orig_len = struct.unpack_from("<IIII", raw, pos)
        pos += 16
        _check(usec < 1_000_000, "tv_usec вне диапазона")
        _check(pos + incl_len <= len(raw), "оборванные данные записи pcap")
        frame = raw[pos : pos + incl_len]
        pos += incl_len
        records.append(
            {
                "sec": sec,
                "usec": usec,
                "incl_len": incl_len,
                "orig_len": orig_len,
                "frame": frame,
                "timestamp_ns": sec * 1_000_000_000 + usec * 1000,
            }
        )
    _check(pos == len(raw), "лишние байты в конце pcap")
    return records


def _parse_summary(line):
    # TIME IFACE PROTO SRC > DST LEN [INFO]
    time_text, iface, proto, rest = line.split(" ", 3)
    src, sep, right = rest.partition(" > ")
    _check(bool(sep), "в строке нет разделителя ' > ': {!r}".format(line))
    match = re.match(r"^(.*) (\d+)( \[.*\])?$", right)
    _check(match is not None, "не разобрать DST/LEN/INFO: {!r}".format(line))
    return {
        "time": time_text,
        "iface": iface,
        "proto": proto,
        "src": src,
        "dst": match.group(1),
        "len": int(match.group(2)),
        "info": (match.group(3) or "").strip(),
        "line": line,
    }


def _summary_lines(output):
    return [line for line in output.splitlines() if _SUMMARY_RE.match(line)]


def _start_and_wait(args):
    proc = subprocess.Popen(
        [sys.executable, SNIFFER] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    # Даём Python импортировать модули и открыть AF_PACKET-сокет.
    time.sleep(0.7)
    if proc.poll() is not None:
        out, err = proc.communicate()
        raise AssertionError(
            "sniffer завершился раньше времени (код {}):\n{}\n{}".format(
                proc.returncode, out, err
            )
        )
    return proc


def _finish(proc, timeout=12):
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        raise AssertionError(
            "sniffer не завершился за {} с.\nstdout:\n{}\nstderr:\n{}".format(
                timeout, out, err
            )
        )
    return proc.returncode, out, err


def check_capture_count_verbose_hexdump(tmp):
    pcap = os.path.join(tmp, "verbose.pcap")
    p4 = _pick_unused_port(socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1")
    p6 = _pick_unused_port(socket.AF_INET6, socket.SOCK_DGRAM, "::1")
    pt = _pick_unused_port(socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1")
    expression = "port {} or port {} or port {}".format(p4, p6, pt)
    proc = _start_and_wait(
        ["-i", "lo", "-v", "-x", "-w", pcap, "-c", "4", expression]
    )

    payload4 = b"sniffer-live-ipv4-udp"
    payload6 = b"sniffer-live-ipv6-udp"
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s4.bind(("127.0.0.1", 0))
        s4.sendto(payload4, ("127.0.0.1", p4))
    finally:
        s4.close()
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s6.bind(("::1", 0))
        s6.sendto(payload6, ("::1", p6))
    finally:
        s6.close()
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.settimeout(2)
    try:
        rc = tcp.connect_ex(("127.0.0.1", pt))
    finally:
        tcp.close()
    _check(rc == errno.ECONNREFUSED, "ожидался RST от закрытого порта, connect_ex={}".format(rc))

    returncode, out, err = _finish(proc)
    _check(returncode == 0, "код выхода {!r}, stderr={!r}".format(returncode, err))
    _check(err == "", "неожиданный stderr: {!r}".format(err))

    lines = out.splitlines()
    summaries = _summary_lines(out)
    _check(len(summaries) == 4, "ожидалось 4 строки пакетов, получено {}:\n{}".format(len(summaries), out))
    fields = [_parse_summary(line) for line in summaries]
    _check(all(f["iface"] == "lo" for f in fields), "в IFACE должен быть lo")

    tcp_fields = [f for f in fields if f["proto"] == "TCP"]
    udp_fields = [f for f in fields if f["proto"] == "UDP"]
    _check(len(tcp_fields) == 2 and len(udp_fields) == 2, "должно быть 2 TCP и 2 UDP:\n" + out)
    syn = [f for f in tcp_fields if f["info"] == "[S]"]
    rst = [f for f in tcp_fields if f["info"] == "[R.]"]
    _check(len(syn) == 1, "не найден ровно один TCP SYN [S]:\n" + out)
    _check(len(rst) == 1, "не найден ровно один TCP RST [R.]:\n" + out)
    _check(syn[0]["dst"] == "127.0.0.1:{}".format(pt), "неверный DST у SYN: " + syn[0]["line"])
    _check(rst[0]["src"] == "127.0.0.1:{}".format(pt), "неверный SRC у RST: " + rst[0]["line"])

    udp4 = [f for f in udp_fields if f["dst"].endswith(":{}".format(p4))]
    udp6 = [f for f in udp_fields if f["dst"].endswith(":{}".format(p6))]
    _check(len(udp4) == 1, "UDP IPv4 должен встретиться ровно один раз (нет дублей loopback):\n" + out)
    _check(udp4[0]["src"].startswith("127.0.0.1:"), "неверный SRC IPv4 UDP: " + udp4[0]["line"])
    _check(udp4[0]["info"] == "", "у UDP не должно быть INFO")
    _check(len(udp6) == 1, "UDP IPv6 должен встретиться ровно один раз:\n" + out)
    _check(udp6[0]["src"].startswith("[::1]:") and udp6[0]["dst"] == "[::1]:{}".format(p6),
           "IPv6-адреса должны быть в квадратных скобках: " + udp6[0]["line"])
    _check(all(len(f["time"]) == 15 and f["time"][8] == "." for f in fields), "TIME не HH:MM:SS.ffffff")

    # Проверяем строки -v построчно.
    _check(sum(1 for line in lines if line.startswith("    Ethernet: ")) == 4, "-v: должно быть 4 строки Ethernet")
    _check(sum(1 for line in lines if line.startswith("    IPv4: ")) == 3, "-v: должно быть 3 строки IPv4")
    _check(sum(1 for line in lines if line.startswith("    IPv6: ")) == 1, "-v: должна быть 1 строка IPv6")
    _check(sum(1 for line in lines if line.startswith("    TCP: ")) == 2, "-v: должно быть 2 строки TCP")
    _check(sum(1 for line in lines if line.startswith("    UDP: ")) == 2, "-v: должно быть 2 строки UDP")
    for required in ("src=00:00:00:00:00:00", "dst=00:00:00:00:00:00", "type=0x0800", "type=0x86dd"):
        _check(any(required in line for line in lines if line.startswith("    Ethernet: ")),
               "в Ethernet -v нет {}".format(required))
    _check(any("flags=[S]" in line and "sport=" in line and "win=" in line and "cksum=0x" in line
               for line in lines if line.startswith("    TCP: ")), "TCP -v: не хватает полей")
    _check(any("flow_label=0x" in line and "hop_limit=" in line and "next_header=17" in line
               for line in lines if line.startswith("    IPv6: ")), "IPv6 -v: не хватает полей")

    records = _read_pcap(pcap)
    _check(len(records) == 4, "в pcap должно быть 4 записи, а не {}".format(len(records)))
    _check(len(summaries) == len(records), "число строк вывода и записей pcap различается")
    for record, field in zip(records, fields):
        _check(record["incl_len"] == record["orig_len"] == field["len"] == len(record["frame"]),
               "длины в pcap/выводе не совпадают: {} vs {}".format(record["incl_len"], field["len"]))
        _check(record["timestamp_ns"] > 1_700_000_000_000_000_000, "в pcap не похоже на реальное время")
        _check(format_timestamp(record["timestamp_ns"]) == field["time"],
               "время в pcap и в выводе различается: {} vs {}".format(format_timestamp(record["timestamp_ns"]), field["time"]))
        decoded = decode_frame(record["frame"])
        _check(decoded.proto == field["proto"] and decoded.src == field["src"]
               and decoded.dst == field["dst"] and decoded.info == field["info"],
               "разбор pcap-кадра не совпал со строкой вывода: {!r} vs {!r}".format(decoded, field))

    _check(any(rec["frame"].endswith(payload4) for rec in records), "в pcap нет IPv4 UDP payload")
    _check(any(rec["frame"].endswith(payload6) for rec in records), "в pcap нет IPv6 UDP payload")
    hex_lines = [line for line in lines if _HEX_RE.match(line)]
    expected_hex_lines = sum((rec["incl_len"] + 15) // 16 for rec in records)
    _check(len(hex_lines) == expected_hex_lines,
           "число строк hex-дампа {} != {}".format(len(hex_lines), expected_hex_lines))
    # Для каждого пакета hex-дамп идёт после его заголовков.
    _check(_HEX_RE.match(lines[-1]) is not None, "вывод должен заканчиваться hex-дампом")
    _check(all(len(line) >= 55 for line in hex_lines), "hex-строка подозрительно короткая")
    print("  [OK] -c/-v/-x/-w, IPv4+IPv6 UDP, TCP [S]/[R.], без дублей loopback")


def check_sigint_flushes_pcap(tmp):
    pcap = os.path.join(tmp, "sigint.pcap")
    port = _pick_unused_port(socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1")
    expression = "udp and dst port {}".format(port)
    proc = _start_and_wait(["-i", "lo", "-w", pcap, expression])
    payloads = [("sigint-{:02d}".format(index)).encode("ascii") for index in range(7)]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        for payload in payloads:
            sent = sock.sendto(payload, ("127.0.0.1", port))
            _check(sent == len(payload), "sendto вернул {}".format(sent))
            time.sleep(0.01)
    finally:
        sock.close()
    time.sleep(0.3)
    started = time.monotonic()
    proc.send_signal(signal.SIGINT)
    returncode, out, err = _finish(proc, timeout=8)
    elapsed = time.monotonic() - started
    _check(returncode == 0, "после Ctrl+C код выхода {!r}, stderr={!r}".format(returncode, err))
    _check(err == "", "после Ctrl+C неожиданный stderr: {!r}".format(err))
    _check(elapsed < 3.0, "выход по Ctrl+C занял слишком долго: {:.2f} с".format(elapsed))

    summaries = _summary_lines(out)
    records = _read_pcap(pcap)
    _check(len(summaries) == 7, "ожидалось 7 строк UDP, получено {}:\n{}".format(len(summaries), out))
    _check(len(records) == 7, "после Ctrl+C в pcap {} записей вместо 7".format(len(records)))
    fields = [_parse_summary(line) for line in summaries]
    for record, field in zip(records, fields):
        _check(format_timestamp(record["timestamp_ns"]) == field["time"], "время pcap/вывод не совпало")
        _check(record["incl_len"] == record["orig_len"] == field["len"], "длина pcap/вывод не совпала")
        _check(field["proto"] == "UDP", "выражение udp and dst port должно оставить только UDP")
        _check(field["dst"] == "127.0.0.1:{}".format(port), "неверный получатель: " + field["line"])
    stored_payloads = [record["frame"][-len(payload):] for record, payload in zip(records, payloads)]
    _check(stored_payloads == payloads, "в pcap попали не все/не те UDP payload после Ctrl+C")
    print("  [OK] SIGINT: выход 0 за {:.2f} с, все 7 пакетов в pcap".format(elapsed))


def check_simple_filters(tmp):
    pcap = os.path.join(tmp, "simple.pcap")
    port = _pick_unused_port(socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1")
    proc = _start_and_wait(
        ["-i", "lo", "--proto", "udp", "--host", "127.0.0.1", "--port", str(port),
         "-c", "1", "-w", pcap]
    )
    # Этот пакет не должен подойти: IPv6-адрес не равен --host 127.0.0.1.
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s6.sendto(b"must-be-filtered", ("::1", port))
    finally:
        s6.close()
    time.sleep(0.15)
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s4.bind(("127.0.0.1", 0))
        s4.sendto(b"simple-filter-match", ("127.0.0.1", port))
    finally:
        s4.close()
    returncode, out, err = _finish(proc)
    _check(returncode == 0 and err == "", "simple filters: rc={} stderr={!r}".format(returncode, err))
    summaries = _summary_lines(out)
    _check(len(summaries) == 1, "simple filters: ожидалась одна строка, получено:\n" + out)
    field = _parse_summary(summaries[0])
    _check(field["proto"] == "UDP" and field["dst"] == "127.0.0.1:{}".format(port),
           "simple filters: неподходящая строка " + summaries[0])
    records = _read_pcap(pcap)
    _check(len(records) == 1 and records[0]["frame"].endswith(b"simple-filter-match"),
           "simple filters: в pcap должен быть только подходящий IPv4 UDP")
    print("  [OK] --proto udp --host 127.0.0.1 --port N (-c 1): отфильтрован IPv6")


def main():
    if not sys.platform.startswith("linux"):
        print("LIVE-тесты пропущены: нужен Linux")
        return 0
    if not hasattr(socket, "AF_PACKET"):
        print("LIVE-тесты пропущены: нет AF_PACKET")
        return 0
    try:
        probe = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        probe.close()
    except PermissionError:
        print("LIVE-тесты пропущены: нужны root или CAP_NET_RAW")
        return 2

    print("LIVE Linux checks (lo):")
    with tempfile.TemporaryDirectory(prefix="sniffer-live-") as tmp:
        check_capture_count_verbose_hexdump(tmp)
        check_sigint_flushes_pcap(tmp)
        check_simple_filters(tmp)
    print("ALL LIVE LINUX CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
