# Получаю пакеты на Windows через Npcap (wpcap.dll).
import ctypes
import os
import threading
from typing import Any, Iterator, List, Optional, Sequence, Set, Tuple

from capture import CaptureError, CapturedPacket, LINKTYPE_ETHERNET, SNAPLEN


class _PcapTimeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]  # Секунды и микросекунды.


class _PcapHeader(ctypes.Structure):
    _fields_ = [("ts", _PcapTimeval), ("caplen", ctypes.c_uint32),  # Время и длина в файле.
                ("length", ctypes.c_uint32)]  # Длина пакета в сети.


class _PcapIf(ctypes.Structure):
    pass  # Поля задаю ниже: next ссылается на такой же тип.


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)), ("name", ctypes.c_char_p),  # Следующий адаптер и имя.
    ("description", ctypes.c_char_p), ("addresses", ctypes.c_void_p),  # Описание и адреса.
    ("flags", ctypes.c_uint),  # Флаги адаптера.
]


def _text(value: Optional[bytes]) -> str:
    """Превращаю байты из Npcap в строку."""
    if not value:
        return ""
    # Npcap может вернуть не UTF-8 — пробую другие кодировки.
    for encoding in ("utf-8", "mbcs", "latin-1"):
        try:
            return value.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return value.decode("utf-8", "replace")


class _Npcap:
    """Подключаю wpcap.dll и нужные функции."""

    def __init__(self) -> None:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        candidates = [os.path.join(root, "System32", "Npcap", "wpcap.dll"), "wpcap.dll"]  # Где искать библиотеку.
        self.dll = None
        self._dll_dirs = []  # Держу ссылки, чтобы Windows не выгрузила пути поиска.
        for path in candidates:
            try:
                directory = os.path.dirname(path)
                if directory and os.path.isfile(path) and hasattr(os, "add_dll_directory"):
                    self._dll_dirs.append(os.add_dll_directory(directory))  # Разрешаю искать DLL в папке Npcap.
                self.dll = ctypes.WinDLL(path)  # Загружаю wpcap.dll.
                break
            except OSError:
                continue
        if self.dll is None:
            raise CaptureError("Не найден wpcap.dll. Установи Npcap.")
        self._declare()

    def _declare(self) -> None:
        """Указываю, что принимают и возвращают функции."""
        dll = self.dll
        void_p = ctypes.c_void_p  # Указатель на данные Npcap.
        char_p = ctypes.c_char_p  # Строка.
        ptr = ctypes.POINTER  # Указатель на тип.

        def declare(name: str, argtypes: list, result: Any) -> Any: 
            function = getattr(dll, name)
            function.argtypes = argtypes
            function.restype = result
            return function

        self.findalldevs = declare(  # Получаю список адаптеров.
            "pcap_findalldevs", [ptr(ptr(_PcapIf)), char_p], ctypes.c_int
        )
        self.freealldevs = declare("pcap_freealldevs", [ptr(_PcapIf)], None)  # Освобождаю список.
        self.create = declare("pcap_create", [char_p, char_p], void_p)  # Создаю захват.
        self.set_snaplen = declare("pcap_set_snaplen", [void_p, ctypes.c_int], ctypes.c_int)  # Задаю размер части пакета.
        self.set_promisc = declare("pcap_set_promisc", [void_p, ctypes.c_int], ctypes.c_int)  # Включаю чужие пакеты.
        self.set_timeout = declare("pcap_set_timeout", [void_p, ctypes.c_int], ctypes.c_int)  # Задаю ожидание.
        self.activate = declare("pcap_activate", [void_p], ctypes.c_int)  # Открываю адаптер.
        self.datalink = declare("pcap_datalink", [void_p], ctypes.c_int)  # Узнаю тип кадров.
        self.setnonblock = declare("pcap_setnonblock", [void_p, ctypes.c_int, char_p], ctypes.c_int)  # Читаю без ожидания.
        self.next_ex = declare(  # Беру следующий пакет.
            "pcap_next_ex", [void_p, ptr(ptr(_PcapHeader)), ptr(ptr(ctypes.c_ubyte))], ctypes.c_int
        )
        self.geterr = declare("pcap_geterr", [void_p], char_p)  # Беру текст ошибки.
        self.close_handle = declare("pcap_close", [void_p], None)  # Закрываю адаптер.

        # Не во всех версиях есть быстрая выдача пакетов.
        self.set_immediate = None
        if hasattr(dll, "pcap_set_immediate_mode"):
            self.set_immediate = declare(  # Прошу Npcap отдавать пакеты сразу.
                "pcap_set_immediate_mode", [void_p, ctypes.c_int], ctypes.c_int
            )

    def error(self, handle: Any) -> str:
        """Беру текст последней ошибки Npcap."""
        message = _text(self.geterr(handle))
        return message or "ошибка Npcap"


_NPCAP: Optional[_Npcap] = None


def _npcap() -> _Npcap:
    global _NPCAP
    if _NPCAP is None:
        _NPCAP = _Npcap()
    return _NPCAP


def _windows_devices(api: _Npcap) -> List[Tuple[bytes, str, str]]:
    """Получаю список сетевых адаптеров."""
    devices: List[Tuple[bytes, str, str]] = []
    alldevs = ctypes.POINTER(_PcapIf)()  # Npcap положит сюда начало списка.
    errbuf = ctypes.create_string_buffer(256)  # Сюда Npcap напишет текст ошибки.
    if api.findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        raise CaptureError("pcap_findalldevs: {}".format(_text(errbuf.value)))
    try:
        node = alldevs
        while node:
            item = node.contents
            if item.name:
                name = _text(item.name)
                devices.append((item.name, name, _text(item.description)))  # Сохраняю сырое имя, имя и описание.
            node = item.next
    finally:
        api.freealldevs(alldevs)
    return devices


def _windows_label(name: str, description: str) -> str:
    """Делаю имя интерфейса без пробелов."""
    return "_".join((description or name.rsplit("\\", 1)[-1]).split())


def _find_windows_device(api: _Npcap, wanted: str) -> Tuple[bytes, str, str]:
    """Ищу адаптер по имени или описанию."""
    key = wanted.strip().casefold()
    if not key:
        raise CaptureError("пустое имя интерфейса")
    for device in _windows_devices(api):
        _raw, name, description = device
        if key in (name.casefold(), description.strip().casefold()):
            return device
    raise CaptureError("Интерфейс не найден: {!r}.".format(wanted))


def _open_npcap(api: _Npcap, raw_name: bytes, label: str) -> Any:
    """Открываю один адаптер через Npcap."""
    errbuf = ctypes.create_string_buffer(256)
    handle = api.create(raw_name, errbuf)  # pcap_create — создаю захват.
    if not handle:
        raise CaptureError("pcap_create({}): {}".format(label, _text(errbuf.value)))
    try:
        # pcap_set_snaplen — задаю максимальную длину пакета.
        if api.set_snaplen(handle, SNAPLEN) != 0:
            raise CaptureError("настройка {!r}: {}".format(label, api.error(handle)))
        # pcap_set_promisc — прошу ловить чужие пакеты.
        if api.set_promisc(handle, 1) != 0:
            raise CaptureError("настройка {!r}: {}".format(label, api.error(handle)))
        # pcap_set_timeout — задаю ожидание.
        if api.set_timeout(handle, 100) != 0:
            raise CaptureError("настройка {!r}: {}".format(label, api.error(handle)))
        # pcap_set_immediate_mode — включаю быструю выдачу пакетов.
        if api.set_immediate is not None and api.set_immediate(handle, 1) != 0:
            raise CaptureError("immediate mode {!r}: {}".format(label, api.error(handle)))
        # pcap_activate — включаю захват.
        if api.activate(handle) < 0:
            raise CaptureError("не удалось открыть {!r}: {}".format(label, api.error(handle)))
        # pcap_datalink — проверяю, что адаптер отдаёт Ethernet-кадры.
        if api.datalink(handle) != LINKTYPE_ETHERNET:
            raise CaptureError(
                "{!r} не отдаёт обычные Ethernet-кадры. "
                "Выбери Wi-Fi или Ethernet.".format(label)
            )
        # pcap_setnonblock — включаю чтение без блокировки.
        if api.setnonblock(handle, 1, errbuf) != 0:
            raise CaptureError("pcap_setnonblock({}): {}".format(label, _text(errbuf.value)))
        return handle
    except Exception:
        api.close_handle(handle)
        raise


class _WindowsCapture:
    """Храню выбранные адаптеры."""

    def __init__(self, interfaces: Sequence[str]) -> None:
        self._api = _npcap()
        self._entries: List[Tuple[Any, str]] = []  # Пары адаптер и подпись
        self._closed = False
        try:
            seen: Set[bytes] = set()  # Уже открытые адаптеры.
            for wanted in interfaces:
                raw_name, name, description = _find_windows_device(self._api, wanted)
                if raw_name in seen:
                    continue
                seen.add(raw_name)
                label = _windows_label(name, description)
                self._entries.append((_open_npcap(self._api, raw_name, label), label))
        except Exception:
            self.close()
            raise

    def packets(self, stop_event: threading.Event) -> Iterator[CapturedPacket]:
        """Читаю пакеты по очереди из всех адаптеров."""
        try:
            while not stop_event.is_set():
                got_any = False
                for handle, label in self._entries:
                    while not stop_event.is_set():
                        # Npcap положит сюда время и длины пакета.
                        header_ptr = ctypes.POINTER(_PcapHeader)()
                        # Npcap положит сюда байты пакета.
                        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
                        # 1 — есть пакет, 0 — пакетов нет, -2 — конец, меньше нуля — ошибка.
                        code = self._api.next_ex(handle, ctypes.byref(header_ptr), ctypes.byref(data_ptr)) #читает с интерфейса пакет
                        if code == 0:
                            break
                        if code == -2:
                            break
                        if code < 0:
                            if self._closed:
                                return
                            raise CaptureError("ошибка чтения с {!r}: {}".format(label, self._api.error(handle)))
                        got_any = True
                        header = header_ptr.contents
                        caplen = int(header.caplen)  # Сколько байт сохранили.
                        wire_len = int(header.length)  # Сколько байт было в сети.
                        data = ctypes.string_at(data_ptr, caplen) if caplen else b""  #                       Копирую байты.
                        # Секунды перевожу в наносекунды, микросекунды — в тысячи наносекунд.
                        timestamp_ns = (
                            int(header.ts.tv_sec) * 1_000_000_000
                            + int(header.ts.tv_usec) * 1000
                        )
                        yield CapturedPacket(timestamp_ns, label, data, wire_len)
                if not got_any:  # Пакетов не было — жду, чтобы не грузить процессор.
                    stop_event.wait(0.01)
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for handle, _label in self._entries:
            try:
                self._api.close_handle(handle)
            except Exception:
                pass
        self._entries.clear()
