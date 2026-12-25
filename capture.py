# Открываю захват пакетов на Windows и храню общие данные о пакете.
import sys
from typing import Any, NamedTuple, Sequence

# Беру максимум байт от одного пакета.
SNAPLEN = 262144
LINKTYPE_ETHERNET = 1


class CaptureError(RuntimeError):
    """Храню текст ошибки захвата; main его печатает."""


class CapturedPacket(NamedTuple):
    timestamp_ns: int  # храню время
    interface: str     # храню имя интерфейса из -i
    data: bytes        # храню байты кадра
    wire_len: int      # храню длину кадра в сети

def create_capture(interfaces: Sequence[str]) -> Any:
    """Открываю захват на Windows."""
    if not interfaces:
        raise CaptureError("не указан интерфейс: -i IFACE")
    if sys.platform != "win32":
        raise CaptureError("захват работает только на Windows с Npcap")
    from capture_windows import _WindowsCapture #тот кто грузит dll и ловит пакеты
    return _WindowsCapture(interfaces)
