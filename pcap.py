# Сохраняю пакеты в файл pcap.
import struct
from typing import Optional

from capture import LINKTYPE_ETHERNET, SNAPLEN

class PcapWriter:
    """Сохраняю pcap сам: 24 байта заголовка файла и записи с кадрами."""

    FILE_HEADER = struct.pack(
        "<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, LINKTYPE_ETHERNET
    )
    # Храню секунды, микросекунды, длины в файле и в сети
    RECORD_HEADER = struct.Struct("<IIII")

    def __init__(self, path: str) -> None:
        self._file = open(path, "wb") # открываю файл для записи в бинарном виде
        self._file.write(self.FILE_HEADER)
        self._file.flush()

    def write_packet(self, timestamp_ns: int, frame: bytes, wire_len: Optional[int] = None) -> None:
        """Дописываю один кадр в файл."""
        seconds, nanoseconds = divmod(int(timestamp_ns), 1_000_000_000)
        usec = nanoseconds // 1000  # перевожу наносекунды в микросекунды для pcap
        self._file.write(self.RECORD_HEADER.pack(
            seconds, usec, len(frame), len(frame) if wire_len is None else int(wire_len)
        ))#время в секундах, микросекундах, длина кадра в файле, длина кадра в сети
        self._file.write(frame)#пишу сам кадр в файл
        # Сразу сохраняю, чтобы Ctrl+C ничего не потерял
        self._file.flush()#почистить буфер

    def close(self) -> None:
        if self._file is not None:
            self._file.flush()
            self._file.close()
            self._file = None
