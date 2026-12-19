"""Самостоятельная запись классического pcap (не pcapng).

Формат:
  глобальный заголовок 24 байта:
    magic=0xa1b2c3d4 (микросекундные метки), version_major=2,
    version_minor=4, thiszone=0, sigfigs=0, snaplen, network=1
    (LINKTYPE_ETHERNET);
  записи пакетов:
    ts_sec (uint32), ts_usec (uint32), incl_len (uint32),
    orig_len (uint32), затем incl_len байт кадра.

Библиотечные pcap_dump* не используются: заголовки упаковываются struct.
"""

from __future__ import annotations

import os
import struct
from typing import BinaryIO, Optional, Union

PCAP_MAGIC_MICROSECONDS = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
LINKTYPE_ETHERNET = 1
# Достаточно для любого Ethernet-кадра, включая jumbo-кадры.
PCAP_SNAPLEN = 262144

_GLOBAL_HEADER = struct.pack(
    "<IHHIIII",
    PCAP_MAGIC_MICROSECONDS,
    PCAP_VERSION_MAJOR,
    PCAP_VERSION_MINOR,
    0,  # thiszone
    0,  # sigfigs
    PCAP_SNAPLEN,
    LINKTYPE_ETHERNET,
)
_PACKET_HEADER = struct.Struct("<IIII")
_NANOSECONDS_PER_SECOND = 1_000_000_000


class PcapWriter:
    """Потоковая запись кадров Ethernet в pcap-файл.

    Файл открывается на запись (перезаписывается), глобальный заголовок
    пишется сразу.  После каждого пакета данные сбрасываются из буфера
    Python в ОС, поэтому штатное завершение (в том числе по Ctrl+C)
    не теряет уже захваченные пакеты.
    """

    def __init__(self, path: Union[str, "os.PathLike[str]"]) -> None:
        self.path = os.fspath(path)
        self._file: Optional[BinaryIO] = None
        self._closed = False
        self.packets_written = 0
        try:
            stream = open(self.path, "wb")
        except OSError as exc:
            raise OSError(
                exc.errno,
                "не удалось открыть pcap-файл {!r}: {}".format(self.path, exc.strerror or exc),
            ) from exc
        try:
            stream.write(_GLOBAL_HEADER)
            stream.flush()
        except Exception:
            stream.close()
            raise
        self._file = stream

    def write_packet(
        self,
        timestamp_ns: int,
        frame: bytes,
        wire_len: Optional[int] = None,
    ) -> None:
        """Добавить кадр и сразу сбросить его в файл."""
        if self._closed or self._file is None:
            raise ValueError("запись в уже закрытый pcap-файл")
        if wire_len is None:
            wire_len = len(frame)
        captured_len = len(frame)
        original_len = int(wire_len)
        if original_len < captured_len:
            original_len = captured_len
        if captured_len > PCAP_SNAPLEN:
            raise ValueError(
                "кадр длиннее snaplen pcap ({} > {})".format(captured_len, PCAP_SNAPLEN)
            )
        if original_len > 0xFFFFFFFF:
            raise ValueError("слишком большая длина пакета для pcap")
        seconds, nanoseconds = divmod(int(timestamp_ns), _NANOSECONDS_PER_SECOND)
        if seconds < 0 or seconds > 0xFFFFFFFF:
            raise ValueError("временная метка вне диапазона классического pcap")
        microseconds = nanoseconds // 1000
        header = _PACKET_HEADER.pack(
            seconds, microseconds, captured_len, original_len
        )
        try:
            self._file.write(header)
            self._file.write(frame)
            self._file.flush()
        except Exception:
            # Файл может оказаться частично записанным; всё равно закрываем
            # его в finally вызывающего кода и сообщаем об ошибке наверх.
            raise
        self.packets_written += 1

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        stream = self._file
        self._file = None
        if stream is not None:
            try:
                stream.flush()
            finally:
                stream.close()

    def __enter__(self) -> "PcapWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
