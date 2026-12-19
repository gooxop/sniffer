"""Командная строка и главный цикл сниффера."""

from __future__ import annotations

import argparse
import ipaddress
import os
import signal
import sys
import threading
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .capture import (
    CaptureError,
    create_capture,
    list_interfaces,
)
from .filters import FilterError, SimpleFilter, parse_filter
from .packet import decode_frame, format_packet
from .pcapfile import PcapWriter


def _positive_int(value: str) -> int:
    try:
        number = int(value, 10)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            "ожидалось целое число, получено {!r}".format(value)
        )
    if number <= 0:
        raise argparse.ArgumentTypeError("N должно быть больше нуля")
    return number


def _port_number(value: str) -> int:
    try:
        number = int(value, 10)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            "ожидалось целое число, получено {!r}".format(value)
        )
    if number < 0 or number > 65535:
        raise argparse.ArgumentTypeError("порт должен быть в диапазоне 0..65535")
    return number


def _ip_argument(value: str) -> Any:
    try:
        # У link-local IPv6 в аргументе может быть зона (%eth0); в пакете её
        # нет, поэтому сравниваем только сам адрес.
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        raise argparse.ArgumentTypeError("некорректный IP-адрес {!r}".format(value))


DESCRIPTION = """\
Консольный сниффер: захватывает Ethernet-кадры, разбирает заголовки
Ethernet/IPv4/IPv6/TCP/UDP, печатает пакеты в реальном времени и (по -w)
сохраняет их в классический pcap-файл (LINKTYPE_ETHERNET).

Для захвата на Linux нужны root или CAP_NET_RAW (AF_PACKET).
На Windows используется установленный Npcap (wpcap.dll).
"""

EPILOG = """\
примеры:
  sniffer -i eth0
  sniffer -i eth0 -v -x --proto tcp --port 443
  sniffer -i eth0 -w dump.pcap -c 1000
  sniffer -i eth0 -i wlan0 -w dump.pcap 'tcp and (port 80 or port 443) and not host 10.0.0.1'

выражение фильтра (регистронезависимо, приоритет: not > and > or):
  tcp | udp | ip | ip6
  [src|dst] host ADDR
  [src|dst] net ADDR/LEN
  [src|dst] port PORT
  and | or | not | ( ... )

--proto, --host, --port и EXPRESSION применяются совместно (логическое И).
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer",
        usage="%(prog)s [OPTIONS] -i IFACE [EXPRESSION]",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument(
        "-i",
        "--interface",
        dest="interfaces",
        action="append",
        metavar="IFACE",
        help="интерфейс для прослушивания; -i можно повторять "
        "(обязательно, кроме --list-interfaces)",
    )
    parser.add_argument(
        "-w",
        dest="write",
        metavar="FILE",
        help="записывать перехваченные пакеты в классический pcap-файл",
    )
    parser.add_argument(
        "-c",
        dest="count",
        type=_positive_int,
        metavar="N",
        help="завершить работу после N принятых пакетов (по умолчанию — до Ctrl+C)",
    )
    parser.add_argument(
        "-v",
        dest="verbose",
        action="store_true",
        help="подробный режим: поля всех разобранных заголовков",
    )
    parser.add_argument(
        "-x",
        dest="hexdump",
        action="store_true",
        help="печатать hex-дамп всего кадра",
    )
    parser.add_argument(
        "--proto",
        dest="proto",
        type=str.lower,
        choices=("tcp", "udp"),
        help="простая фильтрация: только TCP или только UDP",
    )
    parser.add_argument(
        "--host",
        dest="host",
        type=_ip_argument,
        metavar="IP",
        help="простая фильтрация: IP-адрес отправителя или получателя",
    )
    parser.add_argument(
        "--port",
        dest="port",
        type=_port_number,
        metavar="PORT",
        help="простая фильтрация: любой из портов TCP/UDP",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="показать доступные интерфейсы и выйти",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s " + __version__,
    )
    parser.add_argument(
        "expression",
        nargs="*",
        metavar="EXPRESSION",
        help="фильтр в стиле tcpdump (заключайте выражение в кавычки)",
    )
    return parser


def _print_error(message: str) -> None:
    try:
        sys.stderr.write("sniffer: {}\n".format(message))
        sys.stderr.flush()
    except Exception:
        pass


def _silence_broken_stdout() -> None:
    """Перенаправить stdout в devnull, чтобы Python не ругался при выходе."""
    try:
        fileno = sys.stdout.fileno()
    except Exception:
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, fileno)
        finally:
            os.close(devnull)
    except Exception:
        pass


def _show_interfaces() -> int:
    try:
        items = list_interfaces()
    except CaptureError as exc:
        _print_error(str(exc))
        return 1
    for item in items:
        print(item.name)
        if item.description and item.description != item.name:
            print("    описание: {}".format(item.description))
        if item.device_name != item.name:
            print("    устройство: {}".format(item.device_name))
    sys.stdout.flush()
    return 0


def _restore_handlers(previous: Dict[int, Any]) -> None:
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    # parse_intermixed_args позволяет ставить опции и до, и после выражения.
    args = parser.parse_intermixed_args(argv)

    # Не даём кириллице в именах интерфейсов уронить вывод из-за кодировки
    # консоли/пайпа.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    if args.list_interfaces:
        return _show_interfaces()

    if not args.interfaces:
        parser.error("необходимо указать хотя бы один интерфейс: -i IFACE")

    expression_text = " ".join(args.expression).strip()
    try:
        expression = parse_filter(expression_text) if expression_text else None
    except FilterError as exc:
        parser.error("ошибка в выражении фильтра: {}".format(exc))

    simple_filter = SimpleFilter(args.proto, args.host, args.port)
    for name in args.interfaces:
        if not name.strip():
            parser.error("пустое имя интерфейса для -i")

    source: Any = None
    writer: Optional[PcapWriter] = None
    try:
        source = create_capture(args.interfaces)
    except (CaptureError, OSError) as exc:
        _print_error(str(exc))
        return 1

    if args.write is not None:
        try:
            writer = PcapWriter(args.write)
        except (OSError, ValueError) as exc:
            try:
                source.close()
            except Exception:
                pass
            _print_error(str(exc))
            return 1

    stop_event = threading.Event()
    previous_handlers: Dict[int, Any] = {}

    def _request_stop(signum: int, frame: Any) -> None:
        # Обработчик только поднимает флаг.  Текущий уже прочитанный пакет
        # будет полностью обработан, записан в pcap и выведен; затем цикл
        # штатно завершится, файл и сокеты будут закрыты.
        stop_event.set()

    try:
        # SIGBREAK — Windows-аналог прерывания с консоли (Ctrl+Break);
        # на POSIX его просто нет, getattr вернёт None.
        for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                previous_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _request_stop)
            except (ValueError, OSError):
                previous_handlers.pop(sig, None)

        accepted = 0
        status = 0
        packets: Any = None
        try:
            packets = source.packets(stop_event)
            for captured in packets:
                decoded = decode_frame(captured.data)

                # Сначала простые опции (И), затем выражение; все условия И.
                if not simple_filter.matches(decoded):
                    continue
                if expression is not None and not expression.matches(decoded):
                    continue

                # Пишем в файл до вывода в stdout: если пайп закрылся, пакет
                # уже не потеряется для pcap.
                if writer is not None:
                    writer.write_packet(
                        captured.timestamp_ns, captured.data, captured.wire_len
                    )

                text = format_packet(
                    interface=captured.interface,
                    timestamp_ns=captured.timestamp_ns,
                    frame=captured.data,
                    decoded=decoded,
                    verbose=bool(args.verbose),
                    hexdump=bool(args.hexdump),
                    wire_len=captured.wire_len,
                )
                sys.stdout.write(text)
                sys.stdout.flush()
                accepted += 1
                if args.count is not None and accepted >= args.count:
                    break
        except BrokenPipeError:
            # Читатель stdout закрылся (например, `sniffer ... | head`).
            # Это не ошибка захвата: pcap всё равно надо корректно закрыть.
            _silence_broken_stdout()
        except KeyboardInterrupt:
            # На случай, если сигнал пришёл до установки обработчика.
            stop_event.set()
        except (CaptureError, OSError) as exc:
            _print_error(str(exc))
            status = 1
        except Exception as exc:
            _print_error("внутренняя ошибка: {}: {}".format(type(exc).__name__, exc))
            status = 1
        finally:
            if packets is not None:
                try:
                    packets.close()
                except Exception:
                    pass
            try:
                source.close()
            except Exception:
                pass
            if writer is not None:
                try:
                    writer.close()
                except OSError as exc:
                    _print_error("ошибка закрытия pcap-файла: {}".format(exc))
                    if status == 0:
                        status = 1
        return status
    finally:
        _restore_handlers(previous_handlers)
