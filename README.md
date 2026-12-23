# сниффер на Python

Консольная утилита перехватывает Ethernet-кадры, разбирает
Ethernet / IPv4 / IPv6 / TCP / UDP, печатает пакеты в реальном времени
и по `-w` сохраняет их в классический pcap. Нужен только Python 3.8+
и его стандартная библиотека; сторонних пакетов Python нет.


## Запуск

Linux (нужны root или capability `CAP_NET_RAW`):

```bash
python3 sniffer.py --list-interfaces
sudo python3 sniffer.py -i eth0
sudo python3 sniffer.py -i eth0 -v -x --proto tcp --port 443
sudo python3 sniffer.py -i eth0 -w dump.pcap -c 1000
sudo python3 sniffer.py -i eth0 -i wlan0 'tcp and (port 80 or port 443) and not host 10.0.0.1'
```


```powershell
python -X utf8 sniffer.py --list-interfaces
python -X utf8 sniffer.py -i "Intel(R) Wireless-AC 9462" -v -x --proto udp --port 5353
```

`-i` принимает имя адаптера или его описание из списка. Чтобы проверить захват
на Windows, выбери активный Wi-Fi/Ethernet и во втором окне отправь UDP-пакет
на тот же порт. Виртуальный `Adapter for loopback traffic capture` в Npcap
отдаёт DLT_NULL (`DLT=0`), а не Ethernet; программа честно откажется писать его
как `LINKTYPE_ETHERNET`. На Linux `lo` работает: AF_PACKET добавляет к кадрам
Ethernet-заголовок.

Быстрая живая проверка на Linux в двух терминалах:

```bash
# терминал 1
sudo python3 sniffer.py -i lo -v -x -w dump.pcap -c 1 'udp and dst port 5353'

# терминал 2
python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'demo', ('127.0.0.1', 5353))"
```

Тесты не требуют прав root и живого интерфейса:

```bash
python -X utf8 -W error::ResourceWarning -m unittest discover -s tests -v
```

