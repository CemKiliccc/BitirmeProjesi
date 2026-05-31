#!/bin/bash

echo "============================================"
echo "   HONEYPOT CTI SISTEMI BASLATILIYOR..."
echo "============================================"

cd /home/vboxuser/honeypot
source venv/bin/activate

# Eski prosesleri temizle
echo "[*] Eski prosesler temizleniyor..."
fuser -k 2323/tcp 2>/dev/null && echo "  [OK] Port 2323 temizlendi"
fuser -k 2222/tcp 2>/dev/null && echo "  [OK] Port 2222 temizlendi"
fuser -k 8080/tcp 2>/dev/null && echo "  [OK] Port 8080 temizlendi"
fuser -k 2121/tcp 2>/dev/null && echo "  [OK] Port 2121 temizlendi"
fuser -k 5000/tcp 2>/dev/null && echo "  [OK] Port 5000 temizlendi"
pkill -f alert_system.py 2>/dev/null
pkill -f gunicorn 2>/dev/null
sleep 1

# Önceki uyarıları işaretle
echo "[*] Onceki uyarilar isleniyor..."
python3 -c "
import sqlite3, json
DB = '/home/vboxuser/honeypot/honeypot.db'
conn = sqlite3.connect(DB)
cur = conn.cursor()
sent = set()
try:
    cur.execute('SELECT session_id FROM threat_scores WHERE score >= 75')
    for r in cur.fetchall(): sent.add(f'threat_{r[0]}')
except: pass
try:
    cur.execute('SELECT session_id FROM ml_results WHERE is_anomaly=1 AND anomaly_score >= 80')
    for r in cur.fetchall(): sent.add(f'anomaly_{r[0]}')
except: pass
try:
    cur.execute('SELECT src_ip, COUNT(*) as cnt FROM sessions GROUP BY src_ip HAVING cnt >= 5')
    for r in cur.fetchall(): sent.add(f'brute_{r[0]}_{r[1]//10}')
except: pass
try:
    cur.execute('SELECT session_id, command FROM commands WHERE command != \"\"')
    DANGEROUS = ['wget','curl','nc','ncat','bash -i','python -c']
    for r in cur.fetchall():
        if any(d in r[1] for d in DANGEROUS):
            sent.add(f'cmd_{r[0]}_{r[1]}')
except: pass
try:
    cur.execute('SELECT session_id FROM http_sessions WHERE attacks != \"[]\"')
    for r in cur.fetchall(): sent.add(f'http_{r[0]}')
except: pass
conn.close()
with open('/tmp/honeypot_sent_alerts.json', 'w') as f:
    json.dump(list(sent), f)
print(f'  [OK] {len(sent)} onceki uyari isaretlendi')
"

# Telnet Honeypot
echo "[*] Telnet Honeypot baslatiliyor (port 2323)..."
python3 honeypot.py > /tmp/telnet.log 2>&1 &
TELNET_PID=$!
sleep 1
if kill -0 $TELNET_PID 2>/dev/null; then
    echo "  [OK] Telnet Honeypot calisiyor (PID: $TELNET_PID)"
else
    echo "  [HATA] Telnet Honeypot baslatılamadi!"
fi

# SSH Honeypot
echo "[*] SSH Honeypot baslatiliyor (port 2222)..."
python3 ssh_honeypot.py > /tmp/ssh.log 2>&1 &
SSH_PID=$!
sleep 1
if kill -0 $SSH_PID 2>/dev/null; then
    echo "  [OK] SSH Honeypot calisiyor (PID: $SSH_PID)"
else
    echo "  [HATA] SSH Honeypot baslatılamadi!"
fi

# HTTP Honeypot
echo "[*] HTTP Honeypot baslatiliyor (port 8080)..."
python3 http_honeypot.py > /tmp/http.log 2>&1 &
HTTP_PID=$!
sleep 1
if kill -0 $HTTP_PID 2>/dev/null; then
    echo "  [OK] HTTP Honeypot calisiyor (PID: $HTTP_PID)"
else
    echo "  [HATA] HTTP Honeypot baslatılamadi!"
fi

# FTP Honeypot
echo "[*] FTP Honeypot baslatiliyor (port 2121)..."
python3 ftp_honeypot.py > /tmp/ftp.log 2>&1 &
sleep 1

# SMTP Honeypot
echo "[*] SMTP Honeypot baslatiliyor (port 2525)..."
python3 smtp_honeypot.py > /tmp/smtp.log 2>&1 &
SMTP_PID=$!
sleep 1
if kill -0 $SMTP_PID 2>/dev/null; then
    echo "  [OK] SMTP Honeypot calisiyor (PID: $SMTP_PID)"
else
    echo "  [HATA] SMTP Honeypot baslatılamadi"
fi
FTP_PID=$!
sleep 1
if kill -0 $FTP_PID 2>/dev/null; then
    echo "  [OK] FTP Honeypot calisiyor (PID: $FTP_PID)"
else
    echo "  [HATA] FTP Honeypot baslatılamadi!"
fi

# Dashboard
echo "[*] Dashboard baslatiliyor (port 5000)..."
python3 dashboard_live.py > /tmp/dashboard.log 2>&1 &
DASH_PID=$!
sleep 2
if kill -0 $DASH_PID 2>/dev/null; then
    echo "  [OK] Dashboard calisiyor (PID: $DASH_PID)"
else
    echo "  [HATA] Dashboard baslatılamadi!"
fi

# Alert System
echo "[*] Uyari sistemi baslatiliyor..."
python3 alert_system.py > /tmp/alert.log 2>&1 &
ALERT_PID=$!
sleep 1
if kill -0 $ALERT_PID 2>/dev/null; then
    echo "  [OK] Uyari sistemi calisiyor (PID: $ALERT_PID)"
else
    echo "  [HATA] Uyari sistemi baslatılamadi!"
fi

echo ""
echo "============================================"
echo "   TUM SERVISLER AKTIF!"
echo "============================================"
echo "  Telnet Honeypot : port 2323"
echo "  SSH Honeypot    : port 2222"
echo "  HTTP Honeypot   : port 8080"
echo "  FTP Honeypot    : port 2121"
echo "  Dashboard       : http://localhost:5000"
echo "  Nginx           : http://localhost:80"
echo "  Kullanici       : admin / Honeypot2026!"
echo "  Uyari Sistemi   : Her 5 dakikada ozet"
echo "============================================"
echo ""
echo "Durdurmak icin: bash stop.sh"
echo "Durum icin    : bash status.sh"
echo ""
tail -f /tmp/dashboard.log
