# Сниффер

Консольный сниффер на Python: перехватывает Ethernet-кадры, разбирает
Ethernet/IPv4/IPv6/TCP/UDP, выводит пакеты и сохраняет их в pcap.

Нужен Python 3.8+. На Linux — root или `CAP_NET_RAW` (AF_PACKET), на Windows — Npcap.

```bash
python3 sniffer.py -i eth0
python3 sniffer.py -i eth0 -v -x -w dump.pcap -c 100
python3 sniffer.py -i eth0 'tcp and (port 80 or port 443) and not host 10.0.0.1'
```

Windows:

```powershell
python .\sniffer.py --list-interfaces
python .\sniffer.py -i "Беспроводная сеть" -v --proto tcp --port 443
```

Опции:

```text
-i IFACE   интерфейс (обязательно; можно повторять)
-w FILE    записать в классический pcap (LINKTYPE_ETHERNET)
-c N       завершиться после N подходящих пакетов (по умолчанию до Ctrl+C)
-v         выводить поля заголовков
-x         выводить hex-дамп кадра
--proto {tcp|udp} --host IP --port PORT   простые фильтры (объединяются по И)
```

`EXPRESSION`: `tcp`, `udp`, `ip`, `ip6`, `[src|dst] host ADDR`,
`[src|dst] net ADDR/LEN`, `[src|dst] port PORT`, `and`, `or`, `not`, скобки.
Приоритет: `not` > `and` > `or`. Простые опции и `EXPRESSION` объединяются по И.

Формат вывода:

```text
TIME IFACE PROTO SRC > DST LEN [INFO]
```

```text
21:52:01.483920 eth0 TCP 192.168.1.10:51544 > 93.184.216.34:443 74 [S]
    Ethernet: src=52:54:00:12:34:56 dst=00:11:22:33:44:55 type=0x0800
    IPv4: src=192.168.1.10 dst=93.184.216.34 ttl=64 proto=6 len=60 id=0x1c46 flags=DF frag=0 cksum=0x26e9
    TCP: sport=51544 dport=443 seq=1032657110 ack=0 flags=[S] win=64240 cksum=0x3b9e
```

TCP-флаги: `[S]`, `[S.]`, `[P.]`, `[F.]`, `[R.]` и т.п. Для неразобранного
транспорта: `IPv4(proto=1)`, `IPv6(nh=58)`, `ETH(type=0x0806)`.
`-v` показывает поля заголовков, `-x` — hex-дамп.

Тесты: `python -m unittest discover -s tests -v` (Linux live: `sudo python3 tests/live_linux.py`).
