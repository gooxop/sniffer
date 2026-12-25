# Запускаю программу: читаю опции, ловлю пакеты, вывожу и сохраняю результат.
import argparse
import ipaddress
import signal
import sys
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

from capture import CaptureError, create_capture
from filters import FilterError, matches_filter, parse_filter
from packet import decode_frame, format_packet
from pcap import PcapWriter

def _positive_int(value: str) -> int:
    """Проверяю число пакетов: оно должно быть больше нуля."""
    try:
        number = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("ожидалось целое число, получено {!r}".format(value))
    if number <= 0:
        raise argparse.ArgumentTypeError("N должно быть больше нуля")
    return number


def _port_number(value: str) -> int:
    """Проверяю номер порта: от 0 до 65535."""
    try:
        number = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("ожидалось целое число, получено {!r}".format(value))
    if not 0 <= number <= 65535:
        raise argparse.ArgumentTypeError("порт должен быть в диапазоне 0..65535")
    return number


def _ip_argument(value: str) -> Any:
    """Проверяю IP-адрес."""
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        raise argparse.ArgumentTypeError("некорректный IP-адрес {!r}".format(value))


def build_parser() -> argparse.ArgumentParser:
    """Собираю опции командной строки."""
    parser = argparse.ArgumentParser(
        prog="sniffer",
        usage="%(prog)s [OPTIONS] -i IFACE [EXPRESSION]",
        description="Ловлю пакеты, разбираю заголовки и вывожу результат.",
        epilog="Пример: sniffer -i IFACE -v -x --proto tcp --port 443 -w dump.pcap",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,  # не разрешаю сокращать --host до --hosNone
    )
    parser.add_argument("-i", dest="interfaces", action="append", metavar="IFACE",
                        help="интерфейс; можно повторять")
    parser.add_argument("-w", dest="write", metavar="FILE", #если указано, то сохраняю подходящие пакеты в pcap-файл
                        help="записывать подходящие пакеты в файл pcap")
    parser.add_argument("-c", dest="count", type=_positive_int, metavar="N", #если указано, то ловлю только N пакетов, потом выхожу
                        help="остановиться после N подходящих пакетов (по умолчанию до Ctrl+C)")
    parser.add_argument("-v", dest="verbose", action="store_true", #если включено, то выводятся поля заголовков
                        help="показывать поля разобранных заголовков")
    parser.add_argument("-x", dest="show_hex", action="store_true",
                        help="показывать hex-дамп всего кадра")
    parser.add_argument("--proto", dest="proto", type=str.lower, choices=("tcp", "udp"),
                        help="только TCP или только UDP")
    parser.add_argument("--host", dest="host", type=_ip_argument, metavar="IP",
                        help="IP отправителя или получателя")
    parser.add_argument("--port", dest="port", type=_port_number, metavar="PORT",
                        help="любой из портов TCP/UDP")
    parser.add_argument("expression", nargs="*", metavar="EXPRESSION",
                        help="фильтр в стиле tcpdump (в кавычках)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Читаю опции, ловлю пакеты, печатаю и сохраняю."""
    parser = build_parser()
    # Разрешаю опции и до, и после фильтра.
    args = parser.parse_intermixed_args(argv)

    if not args.interfaces:
        parser.error("необходимо указать хотя бы один интерфейс: -i IFACE")
    if any(not name.strip() for name in args.interfaces):
        parser.error("пустое имя интерфейса")
    expression_text = " ".join(args.expression).strip()
    try:
        tree = parse_filter(expression_text) if expression_text else None
    except FilterError as exc:
        parser.error("ошибка в выражении фильтра: {}".format(exc))

    # Собираю условия из опций и текста фильтра. Например:
    # --proto udp - ("proto", "udp")
    conditions: List[Tuple] = []
    if args.proto is not None:
        conditions.append(("proto", args.proto))
    if args.host is not None:
        conditions.append(("host", None, args.host))
    if args.port is not None:
        conditions.append(("port", None, args.port))
    if tree is not None:
        conditions.append(tree)
    expr = None
    # Склеиваю условия через and: A, B, C - ("and", ("and", A, B), C).
    for condition in conditions:
        expr = condition if expr is None else ("and", expr, condition)

    stop_event = threading.Event()
    previous_handlers: Dict[int, Any] = {}
    capture = None
    writer = None
    code = 0

    def request_stop(_signum: int, _frame: Any) -> None:
        # Ctrl+C прошу остановиться; текущий пакет успею записать
        stop_event.set()

    try:
        for signal_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            signum = getattr(signal, signal_name, None)
            if signum is None:
                continue
            try:
                previous_handlers[signum] = signal.getsignal(signum)
                signal.signal(signum, request_stop)
            except (ValueError, OSError):
                previous_handlers.pop(signum, None)

        capture = create_capture(args.interfaces) #                   Создаю объект захвата пакетов на Windows
        if args.write is not None: # Создаю pcap-файл для записи.
            writer = PcapWriter(args.write)

        accepted = 0  # Считаю только подходящие пакеты.
        packets = capture.packets(stop_event)  # Получаю поток пакетов.
        try:
            for captured in packets:  # Беру пакеты по одному.
                decoded = decode_frame(captured.data)  # Разбираю байты пакета.
                if not matches_filter(expr, decoded):  # Проверяю фильтр.
                    continue  
                if writer is not None:
                    # Сначала пишу pcap, потом печатаю.
                    writer.write_packet(captured.timestamp_ns, captured.data, captured.wire_len)
                # Собираю текст для экрана.
                sys.stdout.write(format_packet(
                    captured.interface, captured.timestamp_ns, captured.data, decoded,
                    verbose=bool(args.verbose), show_hex=bool(args.show_hex), #        формиирование расширенного вывода
                    wire_len=captured.wire_len,
                ))
                sys.stdout.flush()  # сразу показываю строку на экране
                accepted += 1  # Запоминаю ещё один подходящий пакет.
                if args.count is not None and accepted >= args.count:  # Дошли до -c N
                    break  
        finally:
            packets.close()
    except KeyboardInterrupt:
        pass  # Ctrl+C до старта — нормальное завершение
    except (CaptureError, OSError) as exc:
        print("sniffer: {}".format(exc), file=sys.stderr)
        code = 1
    finally:
        if capture is not None:
            try:
                capture.close()
            except Exception:
                pass
        if writer is not None:
            try:
                writer.close()
            except OSError as exc:
                print("sniffer: ошибка закрытия pcap: {}".format(exc), file=sys.stderr)
                code = 1
        for signum, handler in previous_handlers.items():
            try:
                signal.signal(signum, handler)
            except (ValueError, OSError):
                pass
    return code


if __name__ == "__main__":
    sys.exit(main())
