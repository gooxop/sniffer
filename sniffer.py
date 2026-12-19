#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Основной исполняемый файл сниффера.

Запуск:
    python sniffer.py -i eth0
    sudo python3 sniffer.py -i eth0 -v -x -w dump.pcap

Реализация лежит в пакете snifferlib рядом со скриптом.  os.path.realpath
позволяет запускать основной файл также через символическую ссылку.
"""

import os
import sys

_ROOT = os.path.dirname(os.path.realpath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from snifferlib.cli import main  # noqa: E402


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
