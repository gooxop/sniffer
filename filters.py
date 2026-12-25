# Разбираю фильтр и проверяю по нему пакеты.
import ipaddress
import re
from typing import Any, Optional, Tuple

from packet import DecodedPacket


class FilterError(ValueError):
    """Сообщаю об ошибке в тексте фильтра."""


_KEYWORDS = {"tcp", "udp", "ip", "ip6", "src", "dst", "host", "net", "port",
             "and", "or", "not"}
_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")  # Скобки и слова — отдельные части.


def parse_filter(text: str) -> Optional[Tuple]:
    """Разбираю строку фильтра; пустая строка — без фильтра."""
    # Например, "tcp and (port 80 or port 443)" превращается в:
    # ("and", ("proto", "tcp"), ("or", ("port", None, 80), ("port", None, 443)))
    tokens = _TOKEN_RE.findall(text)  # Получаю список слов.
    if not tokens:  # Пустой фильтр.
        return None
    if len(tokens) > 300:  # Слишком много слов для разбора.
        raise FilterError("слишком длинное выражение")
    pos = 0  # Номер текущего слова.

    def peek() -> Optional[str]: # проверяю, есть ли ещё слова и возвращаю текущее слово в нижнем регистре
        return tokens[pos].lower() if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return tokens[pos - 1].lower()

    def fail(message: str) -> None: # сообщаю об ошибке в фильтре
        where = "в конце выражения" if pos >= len(tokens) else "у токена {!r}".format(tokens[pos])
        raise FilterError("{}; {}".format(message, where))

    def primary() -> Tuple:
        """Разбираю одно условие фильтра."""
        word = peek()
        if word == "(":  # Скобки: разбираю всё внутри как отдельное выражение.
            take()
            if peek() == ")":
                fail("пустые скобки")
            node = parse_or()
            if peek() != ")":
                fail("ожидалась закрывающая ')'")
            take()
            return node
        if word in ("tcp", "udp", "ip", "ip6"):  # Простое условие протокола.
            take()
            return ("proto", word)  # tcp - ("proto", "tcp")

        qualifier = None  # Направление: src, dst или любое.
        if word in ("src", "dst"):  # Если указано направление.
            qualifier = take()
            word = peek()
        if word not in ("host", "net", "port"):  # После направления нужно host, net или port.
            if qualifier is not None:
                fail("после {} нужен host, net или port".format(qualifier))
            fail("неизвестное слово {!r}".format(word))
        kind = take()  # Вид условия.
        argument = peek()
        if argument is None or argument in ("(", ")") or argument in _KEYWORDS:
            fail("после {} нужен аргумент".format(kind))
        raw_argument = tokens[pos]  # Аргумент как в тексте.
        take()

        if kind == "host":  # Превращаю текст в IP-адрес.
            try:
                # Убираю %eth0 из адреса.
                value: Any = ipaddress.ip_address(raw_argument.split("%", 1)[0])
            except ValueError:
                raise FilterError("некорректный IP-адрес {!r}".format(raw_argument))
            return ("host", qualifier, value)  # host 10.0.0.1 - ("host", None, IP-адрес)
        if kind == "net":  # Превращаю текст в сеть.
            if "/" not in raw_argument:
                raise FilterError("для net нужна маска ADDR/LEN: {!r}".format(raw_argument))
            try:
                value = ipaddress.ip_network(raw_argument, strict=False)
            except ValueError:
                raise FilterError("некорректная сеть {!r}".format(raw_argument))
            return ("net", qualifier, value)  # net 10.0.0.0/24 - ("net", None, сеть)
        try:
            value = int(raw_argument, 10)  # Перевожу порт в число.
        except ValueError:
            raise FilterError("некорректный порт {!r}".format(raw_argument))
        if not 0 <= value <= 65535:  # Проверяю границы порта.
            raise FilterError("порт {} вне диапазона 0..65535".format(value))
        return ("port", qualifier, value)  # dst port 443 - ("port", "dst", 443)

    def parse_not() -> Tuple:
        if peek() == "not":  # "not" переворачивает условие.
            take()
            return ("not", parse_not())  # not tcp - ("not", ("proto", "tcp"))
        return primary()

    def parse_and() -> Tuple:
        node = parse_not()
        while peek() == "and":  # Склеиваю соседние условия через and.
            take()
            node = ("and", node, parse_not())  # tcp and udp - ("and", ("proto", "tcp"), ("proto", "udp"))
        return node

    def parse_or() -> Tuple:
        node = parse_and()
        while peek() == "or":  # Склеиваю соседние условия через or.
            take()
            node = ("or", node, parse_and())  # tcp or udp - ("or", ("proto", "tcp"), ("proto", "udp"))
        return node

    try:
        tree = parse_or()  # Начинаю с самого слабого условия.
    except RecursionError:  # Слишком много скобок или not.
        raise FilterError("слишком глубокая вложенность выражения")
    if pos != len(tokens):  # Остались лишние слова.
        fail("лишний токен")
    return tree


def _address_match(packet: DecodedPacket, qualifier: Optional[str],
                   value: Any, network: bool) -> bool:
    """Проверяю адрес отправителя или получателя."""
    addresses = []  # Собираю адреса, которые нужно проверить.
    if qualifier in (None, "src"):  # Нужен отправитель.
        addresses.append(packet.ip_src)
    if qualifier in (None, "dst"):  # Нужен получатель.
        addresses.append(packet.ip_dst)
    for address in addresses:
        if address is None or address.version != value.version:  # Нет адреса или другой тип IP.
            continue
        # Сравниваю адрес или сеть.
        if network and address in value:
            return True
        if not network and address == value:
            return True
    return False


def matches_filter(node: Optional[Tuple], packet: DecodedPacket) -> bool:
    """Проверяю, подходит ли пакет под фильтр."""
    if node is None:  # Без условий подходит любой пакет.
        return True
    kind = node[0]  # Что проверяет условие.
    if kind == "and":  # Нужны оба условия.
        return matches_filter(node[1], packet) and matches_filter(node[2], packet)
    if kind == "or":  # Хватит одного условия.
        return matches_filter(node[1], packet) or matches_filter(node[2], packet)
    if kind == "not":  # Условие должно не совпасть.
        return not matches_filter(node[1], packet)
    if kind == "proto":
        # Номера протоколов: TCP — 6, UDP — 17; IPv4 — 4, IPv6 — 6.
        return {
            "tcp": packet.ip_proto == 6, "udp": packet.ip_proto == 17,
            "ip": packet.ip_version == 4, "ip6": packet.ip_version == 6,
        }[node[1]]
    qualifier, value = node[1], node[2]  # Направление и значение.
    if kind == "port":
        ports = []  # Собираю порты, которые нужно проверить.
        if qualifier in (None, "src"):
            ports.append(packet.src_port)
        if qualifier in (None, "dst"):
            ports.append(packet.dst_port)
        return value in ports
    return _address_match(packet, qualifier, value, kind == "net")
