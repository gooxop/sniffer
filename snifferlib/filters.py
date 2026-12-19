"""Фильтры сниффера.

Здесь два независимых механизма:

* SimpleFilter — опции --proto/--host/--port (условия объединяются по И);
* parse_filter() — собственный парсер выражений в стиле tcpdump.

BPF и pcap_compile не используются: выражение разбирается рекурсивным
спуском в синтаксическое дерево, а затем проверяется по разобранному пакету.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional, Union

from .packet import DecodedPacket

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class FilterError(ValueError):
    """Синтаксическая ошибка в фильтре-выражении."""


class SimpleFilter:
    """Фильтр по опциям --proto, --host, --port.

    Условия объединяются логическим И.  --host сравнивает IP-адрес
    отправителя или получателя, --port — любой из портов TCP/UDP.
    """

    __slots__ = ("proto", "host", "port")

    def __init__(
        self,
        proto: Optional[str] = None,
        host: Optional[IPAddress] = None,
        port: Optional[int] = None,
    ) -> None:
        self.proto = proto
        self.host = host
        self.port = port

    def matches(self, packet: DecodedPacket) -> bool:
        if self.proto is not None:
            if self.proto == "tcp":
                if packet.ip_proto != 6:
                    return False
            elif self.proto == "udp":
                if packet.ip_proto != 17:
                    return False
            else:
                return False

        if self.host is not None:
            if packet.ip_src != self.host and packet.ip_dst != self.host:
                return False

        if self.port is not None:
            if packet.src_port is None or packet.dst_port is None:
                return False
            if packet.src_port != self.port and packet.dst_port != self.port:
                return False

        return True


# ---------------------------------------------------------------------------
# Синтаксическое дерево выражения


class _Node:
    __slots__ = ()

    def matches(self, packet: DecodedPacket) -> bool:  # pragma: no cover
        raise NotImplementedError


class _MatchAll(_Node):
    __slots__ = ()

    def matches(self, packet: DecodedPacket) -> bool:
        return True


class _Proto(_Node):
    __slots__ = ("kind",)

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def matches(self, packet: DecodedPacket) -> bool:
        # Как и в tcpdump, примитивы tcp/udp — это прежде всего проверка
        # номера протокола IP.  Поэтому tcp совпадает и с последующим
        # фрагментом IPv4 с proto=6 (портов в нём, разумеется, нет).
        if self.kind == "tcp":
            return packet.ip_proto == 6
        if self.kind == "udp":
            return packet.ip_proto == 17
        if self.kind == "ip":
            return packet.ip_version == 4
        if self.kind == "ip6":
            return packet.ip_version == 6
        return False


class _Host(_Node):
    __slots__ = ("qualifier", "address")

    def __init__(self, qualifier: Optional[str], address: IPAddress) -> None:
        self.qualifier = qualifier  # None (src или dst), "src", "dst"
        self.address = address

    def matches(self, packet: DecodedPacket) -> bool:
        if packet.ip_src is None or packet.ip_dst is None:
            return False
        if self.qualifier == "src":
            return packet.ip_src == self.address
        if self.qualifier == "dst":
            return packet.ip_dst == self.address
        return packet.ip_src == self.address or packet.ip_dst == self.address


class _Net(_Node):
    __slots__ = ("qualifier", "network")

    def __init__(self, qualifier: Optional[str], network: IPNetwork) -> None:
        self.qualifier = qualifier
        self.network = network

    def _in_network(self, address: Optional[IPAddress]) -> bool:
        if address is None:
            return False
        if address.version != self.network.version:
            return False
        return address in self.network

    def matches(self, packet: DecodedPacket) -> bool:
        if self.qualifier == "src":
            return self._in_network(packet.ip_src)
        if self.qualifier == "dst":
            return self._in_network(packet.ip_dst)
        return self._in_network(packet.ip_src) or self._in_network(packet.ip_dst)


class _Port(_Node):
    __slots__ = ("qualifier", "port")

    def __init__(self, qualifier: Optional[str], port: int) -> None:
        self.qualifier = qualifier
        self.port = port

    def matches(self, packet: DecodedPacket) -> bool:
        # Порты есть только у успешно разобранных TCP/UDP (или их первых
        # фрагментов); ICMP и прочий payload случайно совпасть не может.
        if packet.src_port is None or packet.dst_port is None:
            return False
        if self.qualifier == "src":
            return packet.src_port == self.port
        if self.qualifier == "dst":
            return packet.dst_port == self.port
        return packet.src_port == self.port or packet.dst_port == self.port


class _Not(_Node):
    __slots__ = ("child",)

    def __init__(self, child: _Node) -> None:
        self.child = child

    def matches(self, packet: DecodedPacket) -> bool:
        return not self.child.matches(packet)


class _And(_Node):
    __slots__ = ("left", "right")

    def __init__(self, left: _Node, right: _Node) -> None:
        self.left = left
        self.right = right

    def matches(self, packet: DecodedPacket) -> bool:
        return self.left.matches(packet) and self.right.matches(packet)


class _Or(_Node):
    __slots__ = ("left", "right")

    def __init__(self, left: _Node, right: _Node) -> None:
        self.left = left
        self.right = right

    def matches(self, packet: DecodedPacket) -> bool:
        return self.left.matches(packet) or self.right.matches(packet)


# ---------------------------------------------------------------------------
# Лексер и рекурсивный разбор

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_PROTO_WORDS = ("tcp", "udp", "ip", "ip6")
_QUALIFIERS = ("src", "dst")
_PRIMITIVES = ("host", "net", "port")
_OPERATORS = ("and", "or", "not")
_RESERVED = set(_PROTO_WORDS + _QUALIFIERS + _PRIMITIVES + _OPERATORS)


def _tokenize(text: str) -> List[str]:
    return _TOKEN_RE.findall(text)


class _Parser:
    def __init__(self, tokens: List[str], source: str) -> None:
        self.tokens = tokens
        self.source = source
        self.pos = 0

    def _peek(self) -> Optional[str]:
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos]

    def _peek_lower(self) -> Optional[str]:
        token = self._peek()
        return None if token is None else token.lower()

    def _take(self) -> str:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _fail(self, message: str) -> "None":
        token = self._peek()
        if token is None:
            where = "в конце выражения"
        else:
            where = "у токена {!r}".format(token)
        raise FilterError("{}; {}".format(message, where))

    def parse(self) -> _Node:
        if not self.tokens:
            return _MatchAll()
        node = self._parse_or()
        if self._peek() is not None:
            self._fail("лишний токен")
        return node

    def _parse_or(self) -> _Node:
        node = self._parse_and()
        while self._peek_lower() == "or":
            self._take()
            node = _Or(node, self._parse_and())
        return node

    def _parse_and(self) -> _Node:
        node = self._parse_not()
        while self._peek_lower() == "and":
            self._take()
            node = _And(node, self._parse_not())
        return node

    def _parse_not(self) -> _Node:
        if self._peek_lower() == "not":
            self._take()
            return _Not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> _Node:
        token = self._peek()
        if token is None:
            self._fail("ожидался примитив или '('")
        lower = token.lower()

        if lower == "(":
            self._take()
            if self._peek() == ")":
                self._fail("пустые скобки")
            node = self._parse_or()
            if self._peek() != ")":
                self._fail("ожидалась закрывающая ')'")
            self._take()
            return node

        if lower in _PROTO_WORDS:
            self._take()
            return _Proto(lower)

        qualifier: Optional[str] = None
        if lower in _QUALIFIERS:
            qualifier = lower
            self._take()
            token = self._peek()
            if token is None:
                self._fail("после {} ожидается host, net или port".format(lower))
            lower = token.lower()

        if lower not in _PRIMITIVES:
            if qualifier is not None:
                self._fail("после {} ожидается host, net или port".format(qualifier))
            self._fail("неизвестное слово {!r}".format(token))

        kind = lower
        self._take()
        argument = self._peek()
        if argument is None or argument in ("(", ")"):
            self._fail("ожидался аргумент для {!r}".format(kind))
        if argument.lower() in _RESERVED:
            self._fail("ожидался аргумент для {!r}, получено ключевое слово {!r}".format(kind, argument))
        self._take()

        if kind == "host":
            # Зону (scope id) у link-local IPv6 отбрасываем: в заголовке
            # пакета её нет, сравниваем сами адреса.
            address_text = argument.split("%", 1)[0]
            try:
                address = ipaddress.ip_address(address_text)
            except ValueError:
                raise FilterError("некорректный IP-адрес {!r}".format(argument))
            return _Host(qualifier, address)

        if kind == "net":
            if "/" not in argument:
                raise FilterError(
                    "для net нужен префикс ADDR/LEN, получено {!r}".format(argument)
                )
            try:
                network = ipaddress.ip_network(argument, strict=False)
            except ValueError:
                raise FilterError("некорректная сеть {!r}".format(argument))
            return _Net(qualifier, network)

        # kind == "port"
        try:
            port = int(argument, 10)
        except ValueError:
            raise FilterError("некорректный номер порта {!r}".format(argument))
        if port < 0 or port > 65535:
            raise FilterError("порт {} вне диапазона 0..65535".format(port))
        return _Port(qualifier, port)


def parse_filter(expression: str) -> _Node:
    """Разобрать выражение tcpdump-стиля.

    Грамматика (приоритет от меньшего к большему):

        expr   := and_expr ('or' and_expr)*
        and    := not_expr ('and' not_expr)*
        not    := 'not' not | primary
        primary:= '(' expr ')' | 'tcp' | 'udp' | 'ip' | 'ip6'
                | [('src'|'dst')] ('host' ADDR | 'net' ADDR/LEN | 'port' PORT)

    Пустое выражение совпадает с любым пакетом.  Ключевые слова
    регистронезависимы.  При ошибке выбрасывается FilterError.
    """
    if not isinstance(expression, str):
        raise FilterError("выражение должно быть строкой")
    tokens = _tokenize(expression)
    try:
        return _Parser(tokens, expression).parse()
    except RecursionError:
        raise FilterError("слишком глубокая вложенность выражения")
