#!/bin/bash

echo "============================================"
echo "   HONEYPOT CTI SISTEMI DURDURULUYOR..."
echo "============================================"

cd /home/vboxuser/honeypot
source venv/bin/activate

fuser -k 2323/tcp 2>/dev/null && echo "  [OK] Telnet durduruldu"
fuser -k 2222/tcp 2>/dev/null && echo "  [OK] SSH durduruldu"
fuser -k 8080/tcp 2>/dev/null && echo "  [OK] HTTP durduruldu"
fuser -k 2121/tcp 2>/dev/null && echo "  [OK] FTP durduruldu"
fuser -k 5000/tcp 2>/dev/null && echo "  [OK] Dashboard durduruldu"

pkill -f honeypot.py 2>/dev/null
pkill -f ssh_honeypot.py 2>/dev/null
pkill -f http_honeypot.py 2>/dev/null
pkill -f ftp_honeypot.py 2>/dev/null
pkill -f smtp_honeypot.py 2>/dev/null
pkill -f dashboard_live.py 2>/dev/null

rm -f /tmp/honeypot_pids.txt

echo ""
echo "  [OK] Tum servisler durduruldu!"
echo "============================================"
