"""Захват Ethernet-кадров.

Linux:  raw-сокет AF_PACKET/SOCK_RAW, привязанный к интерфейсу.
Windows: биндинг к Npcap (wpcap.dll) через ctypes; используется только
         pcap_create/activate/next_ex для получения кадров и времени.

Ни в одном из бэкендов не используются pcap_dump*, pcap_compile,
tcpdump, tshark и готовые библиотеки разбора протоколов.
"""

from __future__ import annotations

import ctypes
import errno
import os
import selectors
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterator, List, Optional, Sequence, Set, Tuple


class CaptureError(RuntimeError):
    """Ошибка выбора интерфейса, открытия сокета или чтения пакетов."""


@dataclass(frozen=True)
class CapturedPacket:
    timestamp_ns: int
    interface: str
    data: bytes
    wire_len: int


@dataclass(frozen=True)
class InterfaceDescription:
    name: str
    description: str
    device_name: str


_MAX_FRAME = 262144


# ===========================================================================
# Linux: AF_PACKET
# ===========================================================================

if sys.platform.startswith("linux"):
    _SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
    _PACKET_ADD_MEMBERSHIP = 1
    _PACKET_MR_PROMISC = 1
    _PACKET_IGNORE_OUTGOING = getattr(socket, "PACKET_IGNORE_OUTGOING", 23)
    _PACKET_OUTGOING = getattr(socket, "PACKET_OUTGOING", 4)
    _SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)
    _ETH_P_ALL = 0x0003
    try:
        _TIMESTAMP_CMSG_SPACE = socket.CMSG_SPACE(struct.calcsize("@ll"))
    except Exception:  # pragma: no cover - экзотическая платформа
        _TIMESTAMP_CMSG_SPACE = 64
else:  # значения не используются, но нужны для импорта модуля
    _SOL_PACKET = 263
    _PACKET_ADD_MEMBERSHIP = 1
    _PACKET_MR_PROMISC = 1
    _PACKET_IGNORE_OUTGOING = 23
    _PACKET_OUTGOING = 4
    _SO_TIMESTAMPNS = 35
    _ETH_P_ALL = 0x0003
    _TIMESTAMP_CMSG_SPACE = 64


def _timestamp_from_ancdata(
    ancdata: Sequence[Tuple[int, int, bytes]]
) -> Optional[int]:
    """Достать SO_TIMESTAMPNS (struct timespec) из ancillary data."""
    timespec_size = struct.calcsize("@ll")
    for level, ctype, data in ancdata:
        if (
            level == socket.SOL_SOCKET
            and ctype == _SO_TIMESTAMPNS
            and len(data) >= timespec_size
        ):
            seconds, nanoseconds = struct.unpack_from("@ll", data, 0)
            if seconds >= 0 and 0 <= nanoseconds < 1_000_000_000:
                return seconds * 1_000_000_000 + nanoseconds
    return None


def _interface_hardware_type(device: str) -> Optional[int]:
    """ARPHRD-тип интерфейса из sysfs (None, если sysfs недоступен)."""
    try:
        with open("/sys/class/net/{}/type".format(device), "r", encoding="ascii") as f:
            return int(f.read().strip())
    except (OSError, UnicodeError, ValueError):
        return None


def _is_loopback_interface(device: str) -> bool:
    """Определить loopback по ARPHRD_LOOPBACK (type=772) из sysfs."""
    hardware_type = _interface_hardware_type(device)
    if hardware_type is None:
        return device == "lo"
    return hardware_type == 772


class _LinuxCapture:
    def __init__(self, requests: Sequence[Tuple[str, str]]) -> None:
        self._selector = selectors.DefaultSelector()
        self._sockets: List[socket.socket] = []
        self._closed = False
        self._seen: Set[str] = set()
        try:
            for device, display in requests:
                if device in self._seen:
                    continue
                self._seen.add(device)
                self._open_interface(device, display)
        except Exception:
            self.close()
            raise

    def _open_interface(self, device: str, display: str) -> None:
        try:
            index = socket.if_nametoindex(device)
        except OSError:
            raise CaptureError(
                "интерфейс не найден: {!r} (проверьте имя; список: ip link)".format(
                    device
                )
            )

        # AF_PACKET/SOCK_RAW на Ethernet и loopback отдаёт кадры с
        # Ethernet-заголовком.  На tun/ppp/raw IP заголовка Ethernet нет,
        # и записывать такие байты как LINKTYPE_ETHERNET было бы неверно.
        hardware_type = _interface_hardware_type(device)
        if hardware_type is not None and hardware_type not in (1, 772):
            raise CaptureError(
                "интерфейс {!r} имеет ARPHRD-тип {}, отличный от Ethernet (1) "
                "или loopback (772); захват возможен только на Ethernet-подобных "
                "интерфейсах с кадрами Ethernet".format(display, hardware_type)
            )

        try:
            sock = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_ALL)
            )
        except PermissionError as exc:
            raise CaptureError(
                "недостаточно прав для захвата на {!r}: нужны root или CAP_NET_RAW".format(
                    display
                )
            ) from exc
        except OSError as exc:
            raise CaptureError(
                "не удалось открыть raw-сокет AF_PACKET для {!r}: {}".format(
                    display, exc
                )
            ) from exc

        try:
            sock.setblocking(False)
            sock.bind((device, 0))

            # Включаем promiscuous mode, как tcpdump по умолчанию.  Если
            # драйвер/интерфейс (например, lo) не поддерживает — не беда.
            try:
                mreq = struct.pack(
                    "=IHH8s", index, _PACKET_MR_PROMISC, 0, b""
                )
                sock.setsockopt(
                    _SOL_PACKET, _PACKET_ADD_MEMBERSHIP, mreq
                )
            except OSError:
                pass

            # По возможности получаем kernel timestamp прибытия пакета.
            try:
                sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
            except OSError:
                pass

            # На loopback AF_PACKET по умолчанию отдаёт каждый кадр дважды:
            # исходящую копию (PACKET_OUTGOING) и входящую.  Это не два
            # пакета, а одна и та же передача.  Просим ядро не отдавать
            # исходящие копии только для loopback; на Ethernet исходящие
            # пакеты нужны и остаются в захвате.
            is_loopback = _is_loopback_interface(device)
            need_outgoing_filter = False
            if is_loopback:
                try:
                    sock.setsockopt(
                        _SOL_PACKET, _PACKET_IGNORE_OUTGOING, 1
                    )
                except OSError:
                    # Старое ядро: отфильтруем копии по sockaddr_ll ниже.
                    need_outgoing_filter = True

            # Увеличиваем буфер приёма, чтобы не терять пакеты под нагрузкой.
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            except OSError:
                pass

            self._selector.register(
                sock,
                selectors.EVENT_READ,
                (display, sock, need_outgoing_filter),
            )
            self._sockets.append(sock)
        except OSError as exc:
            try:
                sock.close()
            except OSError:
                pass
            if isinstance(exc, PermissionError):
                raise CaptureError(
                    "недостаточно прав для захвата на {!r}: нужны root или CAP_NET_RAW".format(
                        display
                    )
                ) from exc
            raise CaptureError(
                "не удалось настроить захват на {!r}: {}".format(display, exc)
            ) from exc
        except Exception:
            sock.close()
            raise

    def packets(self, stop_event: threading.Event) -> Iterator[CapturedPacket]:
        try:
            while not stop_event.is_set():
                try:
                    ready = self._selector.select(timeout=0.1)
                except InterruptedError:
                    continue
                except OSError as exc:
                    if self._closed:
                        return
                    if exc.errno == errno.EINTR:
                        continue
                    raise CaptureError("ошибка ожидания пакетов: {}".format(exc)) from exc

                for key, _mask in ready:
                    display, sock, need_outgoing_filter = key.data
                    try:
                        data, ancdata, _msg_flags, address = sock.recvmsg(
                            _MAX_FRAME, _TIMESTAMP_CMSG_SPACE
                        )
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError as exc:
                        if self._closed:
                            return
                        raise CaptureError(
                            "ошибка чтения пакета с {!r}: {}".format(display, exc)
                        ) from exc

                    # Резервный путь для старых ядер без
                    # PACKET_IGNORE_OUTGOING: у sockaddr_ll третий элемент —
                    # sll_pkttype; пропускаем исходящую копию loopback-кадра.
                    if (
                        need_outgoing_filter
                        and isinstance(address, tuple)
                        and len(address) >= 3
                        and address[2] == _PACKET_OUTGOING
                    ):
                        continue

                    timestamp_ns = _timestamp_from_ancdata(ancdata)
                    if timestamp_ns is None:
                        timestamp_ns = time.time_ns()
                    if not data:
                        continue

                    yield CapturedPacket(
                        timestamp_ns=timestamp_ns,
                        interface=display,
                        data=data,
                        wire_len=len(data),
                    )
                    if stop_event.is_set():
                        return
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._selector.close()
        except Exception:
            pass
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()


# ===========================================================================
# Windows: Npcap (wpcap.dll) через ctypes
# ===========================================================================


class _PcapTimeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapPkthdr(ctypes.Structure):
    _fields_ = [
        ("ts", _PcapTimeval),
        ("caplen", ctypes.c_uint32),
        ("length", ctypes.c_uint32),
    ]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]


def _decode_c_string(value: Optional[bytes]) -> str:
    if not value:
        return ""
    for encoding in ("utf-8", "mbcs", "latin-1"):
        try:
            return value.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return value.decode("utf-8", "replace")


def _guid_from_pcap_name(name: str) -> Optional[str]:
    start = name.find("{")
    end = name.find("}", start + 1)
    if start < 0 or end < 0:
        return None
    return name[start : end + 1].upper()


def _windows_friendly_names() -> dict:
    """Дружественные имена адаптеров (Wi-Fi, Ethernet...) из реестра.

    Npcap в имени устройства использует GUID адаптера; в реестре по этому
    GUID лежит имя подключения.  Это необязательное улучшение: если ключей
    нет, работаем с именем устройства и описанием от pcap_findalldevs.
    """
    result: dict = {}
    try:
        import winreg
    except ImportError:  # не Windows
        return result
    base = (
        r"SYSTEM\CurrentControlSet\Control\Network"
        r"\{4d36e972-e325-11ce-bfc1-08002be10318}"
    )
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return result
    try:
        index = 0
        while True:
            try:
                guid = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            if not guid.startswith("{"):
                continue
            try:
                with winreg.OpenKey(root, guid + "\\Connection") as key:
                    name, _kind = winreg.QueryValueEx(key, "Name")
                if isinstance(name, str) and name:
                    result[guid.upper()] = name
            except OSError:
                continue
    finally:
        root.Close()
    return result


@dataclass(frozen=True)
class _WinDevice:
    name: str
    description: str
    flags: int = 0
    friendly: Optional[str] = None


class _NpcapApi:
    """Ленивый загрузчик wpcap.dll и объявление его сигнатур."""

    def __init__(self) -> None:
        self._dll_cookies: List[Any] = []
        self.dll = self._load_library()
        self._declare_prototypes()

    def _load_library(self) -> Any:
        if sys.platform != "win32":
            raise CaptureError("Npcap-бэкенд доступен только на Windows")
        win_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        candidate_dirs = [
            os.path.join(win_root, "System32", "Npcap"),
            os.path.join(win_root, "System32"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Npcap"),
        ]
        candidates: List[str] = []
        for directory in candidate_dirs:
            if not os.path.isdir(directory):
                continue
            try:
                if hasattr(os, "add_dll_directory"):
                    self._dll_cookies.append(os.add_dll_directory(directory))
            except OSError:
                pass
            path = os.path.join(directory, "wpcap.dll")
            if path not in candidates and os.path.isfile(path):
                candidates.append(path)
        candidates.append("wpcap.dll")

        errors = []
        for candidate in candidates:
            try:
                return ctypes.WinDLL(candidate)
            except OSError as exc:
                errors.append("{}: {}".format(candidate, exc))
        raise CaptureError(
            "не удалось загрузить wpcap.dll. Установите Npcap (режим WinPcap "
            "API-compatible) или запустите утилиту на Linux. Подробности: {}".format(
                "; ".join(errors) if errors else "wpcap.dll не найден"
            )
        )

    def _declare_prototypes(self) -> None:
        dll = self.dll
        dll.pcap_findalldevs.argtypes = [
            ctypes.POINTER(ctypes.POINTER(_PcapIf)),
            ctypes.c_char_p,
        ]
        dll.pcap_findalldevs.restype = ctypes.c_int
        dll.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
        dll.pcap_freealldevs.restype = None
        dll.pcap_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        dll.pcap_create.restype = ctypes.c_void_p
        dll.pcap_set_snaplen.argtypes = [ctypes.c_void_p, ctypes.c_int]
        dll.pcap_set_snaplen.restype = ctypes.c_int
        dll.pcap_set_promisc.argtypes = [ctypes.c_void_p, ctypes.c_int]
        dll.pcap_set_promisc.restype = ctypes.c_int
        dll.pcap_set_timeout.argtypes = [ctypes.c_void_p, ctypes.c_int]
        dll.pcap_set_timeout.restype = ctypes.c_int
        dll.pcap_set_buffer_size.argtypes = [ctypes.c_void_p, ctypes.c_int]
        dll.pcap_set_buffer_size.restype = ctypes.c_int
        dll.pcap_activate.argtypes = [ctypes.c_void_p]
        dll.pcap_activate.restype = ctypes.c_int
        dll.pcap_setnonblock.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_char_p,
        ]
        dll.pcap_setnonblock.restype = ctypes.c_int
        dll.pcap_next_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(_PcapPkthdr)),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
        ]
        dll.pcap_next_ex.restype = ctypes.c_int
        dll.pcap_geterr.argtypes = [ctypes.c_void_p]
        dll.pcap_geterr.restype = ctypes.c_char_p
        dll.pcap_close.argtypes = [ctypes.c_void_p]
        dll.pcap_close.restype = None
        dll.pcap_datalink.argtypes = [ctypes.c_void_p]
        dll.pcap_datalink.restype = ctypes.c_int
        if hasattr(dll, "pcap_statustostr"):
            dll.pcap_statustostr.argtypes = [ctypes.c_int]
            dll.pcap_statustostr.restype = ctypes.c_char_p
        if hasattr(dll, "pcap_set_immediate_mode"):
            dll.pcap_set_immediate_mode.argtypes = [ctypes.c_void_p, ctypes.c_int]
            dll.pcap_set_immediate_mode.restype = ctypes.c_int

    def status_text(self, code: int) -> str:
        text = ""
        if hasattr(self.dll, "pcap_statustostr"):
            try:
                text = _decode_c_string(self.dll.pcap_statustostr(int(code)))
            except Exception:
                text = ""
        if text.startswith("Unknown error"):
            text = ""
        return text or "код {}".format(code)


_NPCAP_API: Optional[_NpcapApi] = None


def _get_npcap() -> _NpcapApi:
    global _NPCAP_API
    if _NPCAP_API is None:
        try:
            _NPCAP_API = _NpcapApi()
        except CaptureError:
            raise
        except Exception as exc:
            raise CaptureError("не удалось инициализировать Npcap: {}".format(exc)) from exc
    return _NPCAP_API


def _win_enumerate_devices(api: _NpcapApi) -> List[_WinDevice]:
    alldevs = ctypes.POINTER(_PcapIf)()
    errbuf = ctypes.create_string_buffer(256)
    rc = api.dll.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
    if rc != 0:
        raise CaptureError(
            "pcap_findalldevs: {}".format(_decode_c_string(errbuf.value) or "код {}".format(rc))
        )
    friendly_names = _windows_friendly_names()
    devices: List[_WinDevice] = []
    try:
        node = alldevs
        while node:
            dev = node.contents
            name = _decode_c_string(dev.name)
            description = _decode_c_string(dev.description)
            if name:
                guid = _guid_from_pcap_name(name)
                friendly = friendly_names.get(guid) if guid else None
                devices.append(
                    _WinDevice(name, description, int(dev.flags), friendly)
                )
            node = dev.next
    finally:
        api.dll.pcap_freealldevs(alldevs)
    return devices


def _device_label(device: _WinDevice) -> str:
    return device.friendly or device.description or device.name


def _display_name_for_windows(device: _WinDevice) -> str:
    """Имя для колонки IFACE: без пробелов, чтобы не ломать формат строки."""
    label = _device_label(device)
    return "_".join(label.split())


def _format_windows_hints(devices: Sequence[_WinDevice]) -> str:
    lines = ["Доступные интерфейсы:"]
    for device in devices:
        label = _device_label(device)
        lines.append("  {}".format(label))
        if device.description and device.description != label:
            lines.append("      {}".format(device.description))
        lines.append("      {}".format(device.name))
    return "\n".join(lines)


def _resolve_windows_device(arg: str, devices: Sequence[_WinDevice]) -> _WinDevice:
    key = arg.strip()
    if not key:
        raise CaptureError("пустое имя интерфейса")
    folded = key.casefold()

    exact: List[_WinDevice] = []
    for device in devices:
        names = [device.name, device.description, device.friendly]
        if any(value and value.casefold() == folded for value in names):
            exact.append(device)
    if not exact:
        # Разрешаем сокращённые варианты имени устройства Npcap:
        # NPF_{GUID}, {GUID}, NPF_Loopback и т.п.
        for device in devices:
            tail = device.name.rsplit("\\", 1)[-1]
            variants = {tail}
            if tail.upper().startswith("NPF_"):
                variants.add(tail[4:])
            if any(variant.casefold() == folded for variant in variants):
                exact.append(device)

    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise CaptureError(
            "неоднозначное имя интерфейса {!r}; подходят: {}".format(
                arg, ", ".join("{} ({})".format(_device_label(d), d.name) for d in exact)
            )
        )

    partial = []
    for device in devices:
        candidates = [device.name, device.description, device.friendly]
        if any(value and folded in value.casefold() for value in candidates):
            partial.append(device)
    if len(partial) == 1:
        return partial[0]
    if len(partial) > 1:
        raise CaptureError(
            "неоднозначное имя интерфейса {!r}; подходят: {}".format(
                arg,
                ", ".join("{} ({})".format(_device_label(d), d.name) for d in partial),
            )
        )

    raise CaptureError(
        "интерфейс не найден: {!r}.\n{}".format(arg, _format_windows_hints(devices))
    )


class _WindowsCapture:
    def __init__(
        self, api: _NpcapApi, requests: Sequence[Tuple[_WinDevice, str]]
    ) -> None:
        self._api = api
        self._entries: List[Tuple[Any, str, str]] = []
        self._closed = False
        try:
            for device, display in requests:
                handle = self._open_interface(device, display)
                self._entries.append((handle, display, device.name))
        except Exception:
            self.close()
            raise

    def _activation_error(
        self, handle: Any, operation: str, code: int
    ) -> CaptureError:
        try:
            err = _decode_c_string(self._api.dll.pcap_geterr(handle))
        except Exception:
            err = ""
        detail = err or self._api.status_text(code)
        return CaptureError("{}: {}".format(operation, detail))

    def _open_interface(self, device: _WinDevice, display: str) -> Any:
        dll = self._api.dll
        errbuf = ctypes.create_string_buffer(256)
        handle = dll.pcap_create(device.name.encode("utf-8"), errbuf)
        if not handle:
            raise CaptureError(
                "не удалось открыть интерфейс {!r} ({}): {}".format(
                    display,
                    device.name,
                    _decode_c_string(errbuf.value) or "pcap_create вернул NULL",
                )
            )
        try:
            steps = [
                ("pcap_set_snaplen", dll.pcap_set_snaplen(handle, _MAX_FRAME)),
                ("pcap_set_promisc", dll.pcap_set_promisc(handle, 1)),
                ("pcap_set_timeout", dll.pcap_set_timeout(handle, 100)),
            ]
            if hasattr(dll, "pcap_set_immediate_mode"):
                steps.append(
                    ("pcap_set_immediate_mode", dll.pcap_set_immediate_mode(handle, 1))
                )
            steps.append(
                ("pcap_set_buffer_size", dll.pcap_set_buffer_size(handle, 4 * 1024 * 1024))
            )
            for name, code in steps:
                if code != 0:
                    raise self._activation_error(handle, name, code)

            activation = dll.pcap_activate(handle)
            if activation < 0:
                try:
                    err = _decode_c_string(dll.pcap_geterr(handle))
                except Exception:
                    err = ""
                raise CaptureError(
                    "не удалось активировать захват на {!r} ({}): {}".format(
                        display,
                        device.name,
                        err or self._api.status_text(activation),
                    )
                )

            datalink = dll.pcap_datalink(handle)
            if datalink != 1:
                raise CaptureError(
                    "интерфейс {!r} имеет тип канального уровня DLT={}, а не "
                    "Ethernet (LINKTYPE_ETHERNET=1). На Windows не используйте "
                    "Npcap Loopback; выберите Ethernet/Wi-Fi/vEthernet-адаптер.".format(
                        display, datalink
                    )
                )

            nb = dll.pcap_setnonblock(handle, 1, errbuf)
            if nb != 0:
                raise CaptureError(
                    "pcap_setnonblock: {}".format(
                        _decode_c_string(errbuf.value)
                        or self._api.status_text(nb)
                    )
                )
            return handle
        except Exception:
            try:
                dll.pcap_close(handle)
            except Exception:
                pass
            raise

    def packets(self, stop_event: threading.Event) -> Iterator[CapturedPacket]:
        dll = self._api.dll
        try:
            while not stop_event.is_set():
                received_any = False
                for handle, display, device_name in self._entries:
                    while not stop_event.is_set():
                        header_ptr = ctypes.POINTER(_PcapPkthdr)()
                        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
                        rc = dll.pcap_next_ex(
                            handle,
                            ctypes.byref(header_ptr),
                            ctypes.byref(data_ptr),
                        )
                        if rc == 1:
                            received_any = True
                            header = header_ptr.contents
                            caplen = int(header.caplen)
                            wire_len = int(header.length)
                            if caplen:
                                data = ctypes.string_at(data_ptr, caplen)
                            else:
                                data = b""
                            timestamp_ns = (
                                int(header.ts.tv_sec) * 1_000_000_000
                                + int(header.ts.tv_usec) * 1000
                            )
                            if timestamp_ns <= 0:
                                timestamp_ns = time.time_ns()
                            yield CapturedPacket(
                                timestamp_ns=timestamp_ns,
                                interface=display,
                                data=data,
                                wire_len=wire_len,
                            )
                            continue
                        if rc == 0:
                            break
                        if rc == -2:
                            # EOF для live-захвата нештатная ситуация, но не
                            # повод падать: просто перестаём читать этот handle.
                            break
                        if rc == -1:
                            try:
                                err = _decode_c_string(dll.pcap_geterr(handle))
                            except Exception:
                                err = ""
                            if self._closed:
                                return
                            raise CaptureError(
                                "ошибка чтения с {!r} ({}): {}".format(
                                    display, device_name, err or "pcap_next_ex=-1"
                                )
                            )
                        raise CaptureError(
                            "pcap_next_ex вернул неожиданный код {} на {!r}".format(
                                rc, display
                            )
                        )
                if not received_any:
                    # Event.wait просыпается сразу после stop_event.set()
                    # из обработчика Ctrl+C.
                    stop_event.wait(0.002)
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for handle, _display, _name in self._entries:
            try:
                self._api.dll.pcap_close(handle)
            except Exception:
                pass
        self._entries.clear()


# ===========================================================================
# Публичные функции выбора бэкенда
# ===========================================================================


def create_capture(interfaces: Sequence[str]) -> Any:
    """Открыть захват на перечисленных интерфейсах.

    Возвращает объект с методами packets(stop_event) и close().
    """
    if not interfaces:
        raise CaptureError("не указан ни один интерфейс (-i IFACE)")

    if sys.platform.startswith("linux"):
        requests: List[Tuple[str, str]] = []
        seen: Set[str] = set()
        for name in interfaces:
            if not name:
                raise CaptureError("пустое имя интерфейса")
            if name in seen:
                continue
            seen.add(name)
            requests.append((name, name))
        return _LinuxCapture(requests)

    if sys.platform == "win32":
        api = _get_npcap()
        devices = _win_enumerate_devices(api)
        requests_win: List[Tuple[_WinDevice, str]] = []
        seen_win: Set[str] = set()
        for name in interfaces:
            device = _resolve_windows_device(name, devices)
            key = device.name.casefold()
            if key in seen_win:
                continue
            seen_win.add(key)
            requests_win.append((device, _display_name_for_windows(device)))
        return _WindowsCapture(api, requests_win)

    raise CaptureError(
        "захват не поддерживается на платформе {!r}; поддерживаются Linux "
        "(AF_PACKET) и Windows (Npcap)".format(sys.platform)
    )


def list_interfaces() -> List[InterfaceDescription]:
    """Список интерфейсов для --list-interfaces."""
    if sys.platform.startswith("linux"):
        try:
            return [
                InterfaceDescription(name=name, description="", device_name=name)
                for _index, name in socket.if_nameindex()
            ]
        except OSError as exc:
            raise CaptureError("не удалось получить список интерфейсов: {}".format(exc)) from exc

    if sys.platform == "win32":
        api = _get_npcap()
        devices = _win_enumerate_devices(api)
        result = []
        for device in devices:
            result.append(
                InterfaceDescription(
                    name=_device_label(device),
                    description=device.description,
                    device_name=device.name,
                )
            )
        return result

    raise CaptureError(
        "список интерфейсов не поддерживается на платформе {!r}".format(sys.platform)
    )
