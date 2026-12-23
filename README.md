```powershell
# Windows: нужен Python 3.8+ и Npcap

# UDP, терминал 1
# Вместо Intel(R) Wireless-AC 9462 — имя своего Wi-Fi.
# Вместо 192.168.0.1 — шлюз своей сети.
python -X utf8 sniffer.py -i "Intel(R) Wireless-AC 9462" -c 1 -v -x -w dump.pcap --proto udp --port 54321 "udp and dst port 54321"

# UDP, терминал 2
python -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'hello',('192.168.0.1',54321)); s.close()"

# TCP, терминал 1
python -X utf8 sniffer.py -i "Intel(R) Wireless-AC 9462" -c 1 -v -w tcp.pcap --proto tcp --port 54322

# TCP, терминал 2
python -c "import socket; s=socket.socket(); s.settimeout(0.5); s.connect_ex(('192.168.0.1',54322)); s.close()"

# Открыть pcap в Wireshark
& "C:\Program Files\Wireshark\Wireshark.exe" .\dump.pcap
& "C:\Program Files\Wireshark\Wireshark.exe" .\tcp.pcap

# Обычный запуск; остановить — Ctrl+C
python -X utf8 sniffer.py -i "Intel(R) Wireless-AC 9462"
python -X utf8 sniffer.py -i "Intel(R) Wireless-AC 9462" -w all.pcap
```
