#!/bin/bash

echo "============================================"
echo "   HONEYPOT CTI SISTEM DURUMU"
echo "============================================"

check_port() {
    local port=$1
    local name=$2
    if fuser $port/tcp > /dev/null 2>&1; then
        pid=$(fuser $port/tcp 2>/dev/null)
        echo "  [AKTIF] $name (port $port) - PID: $pid"
    else
        echo "  [KAPALI] $name (port $port)"
    fi
}

check_port 2323 "Telnet Honeypot"
check_port 2222 "SSH Honeypot"
check_port 8080 "HTTP Honeypot"
check_port 2121 "FTP Honeypot"
check_port 5000 "Dashboard"

echo ""
echo "--- Veritabani Istatistikleri ---"
cd /home/vboxuser/honeypot
source venv/bin/activate

python3 -c "
import sqlite3
conn = sqlite3.connect('honeypot.db')
cur = conn.cursor()

try:
    cur.execute('SELECT COUNT(*) FROM sessions')
    print(f'  Toplam Baglanti : {cur.fetchone()[0]}')
except: pass

try:
    cur.execute('SELECT COUNT(*) FROM commands WHERE command != \"\"')
    print(f'  Toplam Komut    : {cur.fetchone()[0]}')
except: pass

try:
    cur.execute('SELECT COUNT(*) FROM http_sessions')
    print(f'  HTTP Istegi     : {cur.fetchone()[0]}')
except: pass

try:
    cur.execute('SELECT COUNT(*) FROM ftp_sessions')
    print(f'  FTP Oturumu     : {cur.fetchone()[0]}')
except: pass

try:
    cur.execute('SELECT timestamp FROM sessions ORDER BY timestamp DESC LIMIT 1')
    lt = cur.fetchone()
    print(f'  Son Saldiri     : {lt[0][11:19] if lt else \"-\"}')
except: pass

conn.close()
"
echo "============================================"
