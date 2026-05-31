import sqlite3
import smtplib
import time
import json
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

DB = "/app/honeypot.db"

# E-posta ayarları
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SENDER_EMAIL = "dev.cemkilic@gmail.com"       # Buraya kendi e-postanı yaz
SENDER_PASSWORD = "yevx oceu imzz tyxl "        # 16 haneli App Password
RECEIVER_EMAIL = "dev.cemkilic@gmail.com"      # Alıcı e-posta

# Uyarı eşikleri
THRESHOLDS = {
    "threat_score": 75,
    "anomaly_score": 80,
    "brute_force": 5,
}

# Gönderilen uyarıları takip et
sent_alerts = set()
ALERT_INTERVAL = 300  # 5 dakikada bir özet gönder
last_report_time = 0

def send_email(subject, html_body):
    try:
        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL
        msg.attach(MIMEText(html_body, 'html'))
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.send_message(msg)
        print(f"[✓] E-posta gönderildi: {subject}")
        return True
    except Exception as e:
        print(f"[✗] E-posta hatası: {e}")
        return False

def log_alert(alert_type, src_ip, details):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, alert_type TEXT,
        src_ip TEXT, details TEXT)""")
    cur.execute("INSERT INTO alerts VALUES (NULL,?,?,?,?)",
        (datetime.now().isoformat(), alert_type, src_ip, details))
    conn.commit()
    conn.close()

def collect_all_alerts():
    """Tüm uyarıları topla, tek rapor oluştur"""
    alerts = {
        "threat_scores": [],
        "anomalies": [],
        "brute_force": [],
        "dangerous_cmds": [],
        "http_attacks": [],
    }

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    # 1. Yüksek tehdit skorları
    try:
        cur.execute("""
            SELECT t.session_id, t.score, t.level, s.src_ip,
                   s.username, s.password, s.timestamp, s.protocol
            FROM threat_scores t
            JOIN sessions s ON t.session_id = s.session_id
            WHERE t.score >= ?
            ORDER BY t.score DESC LIMIT 5
        """, [THRESHOLDS["threat_score"]])
        for r in cur.fetchall():
            key = f"threat_{r[0]}"
            if key not in sent_alerts:
                alerts["threat_scores"].append(r)
                sent_alerts.add(key)
    except: pass

    # 2. AI anomaliler
    try:
        cur.execute("""
            SELECT m.session_id, m.anomaly_score, m.src_ip,
                   s.username, s.password, s.timestamp
            FROM ml_results m
            JOIN sessions s ON m.session_id = s.session_id
            WHERE m.is_anomaly=1 AND m.anomaly_score >= ?
            ORDER BY m.anomaly_score DESC LIMIT 5
        """, [THRESHOLDS["anomaly_score"]])
        for r in cur.fetchall():
            key = f"anomaly_{r[0]}"
            if key not in sent_alerts:
                alerts["anomalies"].append(r)
                sent_alerts.add(key)
    except: pass

    # 3. Brute force
    try:
        cur.execute("""
            SELECT src_ip, COUNT(*) as cnt, protocol
            FROM sessions
            GROUP BY src_ip
            HAVING cnt >= ?
            ORDER BY cnt DESC
        """, [THRESHOLDS["brute_force"]])
        for r in cur.fetchall():
            key = f"brute_{r[0]}_{r[1]//10}"
            if key not in sent_alerts:
                alerts["brute_force"].append(r)
                sent_alerts.add(key)
    except: pass

    # 4. Tehlikeli komutlar
    DANGEROUS = ["wget", "curl", "nc", "ncat", "bash -i", "python -c"]
    try:
        cur.execute("""
            SELECT c.session_id, c.src_ip, c.command, c.timestamp,
                   s.username
            FROM commands c
            JOIN sessions s ON c.session_id = s.session_id
            WHERE c.command != ''
        """)
        for r in cur.fetchall():
            if any(d in r[2] for d in DANGEROUS):
                key = f"cmd_{r[0]}_{r[2]}"
                if key not in sent_alerts:
                    alerts["dangerous_cmds"].append(r)
                    sent_alerts.add(key)
    except: pass

    # 5. HTTP saldırıları
    try:
        cur.execute("""
            SELECT session_id, src_ip, method, path, attacks, timestamp
            FROM http_sessions
            WHERE attacks != '[]'
            ORDER BY timestamp DESC LIMIT 5
        """)
        for r in cur.fetchall():
            key = f"http_{r[0]}"
            if key not in sent_alerts:
                alerts["http_attacks"].append(r)
                sent_alerts.add(key)
    except: pass

    conn.close()
    return alerts

def build_summary_email(alerts):
    """Tüm uyarıları tek bir e-postada özetle"""
    total = sum(len(v) for v in alerts.values())
    if total == 0:
        return None, None

    now = datetime.now().strftime('%d.%m.%Y %H:%M')

    html = f"""
    <html><body style='background:#0d1117;color:#c9d1d9;font-family:monospace;padding:20px'>
    <h1 style='color:#f85149'>⚠ HONEYPOT CTI — SALDIRI UYARI RAPORU</h1>
    <p style='color:#8b949e'>{now} — Toplam {total} yeni uyarı tespit edildi</p>
    <hr style='border-color:#30363d'>
    """

    # Tehdit skorları
    if alerts["threat_scores"]:
        html += f"""
        <h2 style='color:#f85149'>🔴 Yüksek Tehdit Skoru ({len(alerts['threat_scores'])} olay)</h2>
        <table style='width:100%;border-collapse:collapse;margin-bottom:20px'>
        <tr style='background:#2d2108'>
            <th style='padding:8px;text-align:left'>Zaman</th>
            <th style='padding:8px'>IP</th>
            <th style='padding:8px'>Kullanıcı</th>
            <th style='padding:8px'>Parola</th>
            <th style='padding:8px'>Skor</th>
            <th style='padding:8px'>Seviye</th>
        </tr>"""
        for sid, score, level, ip, user, pwd, ts, proto in alerts["threat_scores"]:
            html += f"""
            <tr style='border-bottom:1px solid #30363d'>
                <td style='padding:6px'>{ts[11:19]}</td>
                <td style='padding:6px;color:#f85149'>{ip}</td>
                <td style='padding:6px'>{user}</td>
                <td style='padding:6px'>{pwd}</td>
                <td style='padding:6px;color:#f85149;font-weight:bold'>{score}/100</td>
                <td style='padding:6px;color:#e3b341'>{level}</td>
            </tr>"""
        html += "</table>"

    # AI anomaliler
    if alerts["anomalies"]:
        html += f"""
        <h2 style='color:#ff9f43'>🤖 AI Anomali Tespiti ({len(alerts['anomalies'])} olay)</h2>
        <table style='width:100%;border-collapse:collapse;margin-bottom:20px'>
        <tr style='background:#2d1f0a'>
            <th style='padding:8px;text-align:left'>Zaman</th>
            <th style='padding:8px'>IP</th>
            <th style='padding:8px'>Kullanıcı</th>
            <th style='padding:8px'>Parola</th>
            <th style='padding:8px'>AI Skor</th>
        </tr>"""
        for sid, score, ip, user, pwd, ts in alerts["anomalies"]:
            html += f"""
            <tr style='border-bottom:1px solid #30363d'>
                <td style='padding:6px'>{ts[11:19]}</td>
                <td style='padding:6px;color:#ff9f43'>{ip}</td>
                <td style='padding:6px'>{user}</td>
                <td style='padding:6px'>{pwd}</td>
                <td style='padding:6px;color:#ff9f43;font-weight:bold'>{score:.1f}/100</td>
            </tr>"""
        html += "</table>"

    # Brute force
    if alerts["brute_force"]:
        html += f"""
        <h2 style='color:#e3b341'>⚡ Brute-Force Saldırısı ({len(alerts['brute_force'])} IP)</h2>
        <table style='width:100%;border-collapse:collapse;margin-bottom:20px'>
        <tr style='background:#2d2108'>
            <th style='padding:8px;text-align:left'>IP Adresi</th>
            <th style='padding:8px'>Deneme Sayısı</th>
            <th style='padding:8px'>Protokol</th>
        </tr>"""
        for ip, cnt, proto in alerts["brute_force"]:
            html += f"""
            <tr style='border-bottom:1px solid #30363d'>
                <td style='padding:6px;color:#e3b341'>{ip}</td>
                <td style='padding:6px;font-weight:bold'>{cnt}</td>
                <td style='padding:6px'>{proto or 'Telnet'}</td>
            </tr>"""
        html += "</table>"

    # Tehlikeli komutlar
    if alerts["dangerous_cmds"]:
        html += f"""
        <h2 style='color:#f778ba'>💀 Tehlikeli Komut ({len(alerts['dangerous_cmds'])} olay)</h2>
        <table style='width:100%;border-collapse:collapse;margin-bottom:20px'>
        <tr style='background:#2d0d2d'>
            <th style='padding:8px;text-align:left'>Zaman</th>
            <th style='padding:8px'>IP</th>
            <th style='padding:8px'>Komut</th>
            <th style='padding:8px'>Kullanıcı</th>
        </tr>"""
        for sid, ip, cmd, ts, user in alerts["dangerous_cmds"]:
            html += f"""
            <tr style='border-bottom:1px solid #30363d'>
                <td style='padding:6px'>{ts[11:19]}</td>
                <td style='padding:6px;color:#f778ba'>{ip}</td>
                <td style='padding:6px;color:#f85149;font-weight:bold'>{cmd}</td>
                <td style='padding:6px'>{user}</td>
            </tr>"""
        html += "</table>"

    # HTTP saldırıları
    if alerts["http_attacks"]:
        html += f"""
        <h2 style='color:#a371f7'>🌐 HTTP Saldırısı ({len(alerts['http_attacks'])} olay)</h2>
        <table style='width:100%;border-collapse:collapse;margin-bottom:20px'>
        <tr style='background:#1a0d2e'>
            <th style='padding:8px;text-align:left'>Zaman</th>
            <th style='padding:8px'>IP</th>
            <th style='padding:8px'>Method</th>
            <th style='padding:8px'>Path</th>
            <th style='padding:8px'>Saldırı</th>
        </tr>"""
        for sid, ip, method, path, attacks_json, ts in alerts["http_attacks"]:
            try:
                attacks = ', '.join(json.loads(attacks_json))
            except:
                attacks = attacks_json
            html += f"""
            <tr style='border-bottom:1px solid #30363d'>
                <td style='padding:6px'>{ts[11:19]}</td>
                <td style='padding:6px;color:#a371f7'>{ip}</td>
                <td style='padding:6px'>{method}</td>
                <td style='padding:6px'>{path}</td>
                <td style='padding:6px;color:#f85149'>{attacks}</td>
            </tr>"""
        html += "</table>"

    html += f"""
    <hr style='border-color:#30363d'>
    <p style='color:#8b949e'>
        Dashboard: <a href='http://localhost:5000' style='color:#58a6ff'>http://localhost:5000</a>
    </p>
    <p style='color:#8b949e;font-size:11px'>
        Honeypot CTI System — İstanbul Atlas Üniversitesi | Cem KILIÇ - 220401044
    </p>
    </body></html>"""

    subject = f"🚨 Honeypot CTI — {total} Yeni Uyarı | {now}"
    return subject, html

def monitor_loop():
    global last_report_time
    print("[*] Uyarı sistemi başlatıldı")
    print(f"[*] Her {ALERT_INTERVAL//60} dakikada bir özet e-posta gönderilecek")
    print("[*] Kontrol edilen uyarılar:")
    print(f"    - Tehdit skoru >= {THRESHOLDS['threat_score']}")
    print(f"    - AI anomali >= {THRESHOLDS['anomaly_score']}")
    print(f"    - Brute-force >= {THRESHOLDS['brute_force']} deneme")
    print("    - Tehlikeli komutlar (wget, curl, nc...)")
    print("    - HTTP saldırıları")

    while True:
        alerts = collect_all_alerts()
        total = sum(len(v) for v in alerts.values())

        if total > 0:
            subject, html = build_summary_email(alerts)
            if subject and html:
                # DB'ye kaydet
                for atype, items in alerts.items():
                    for item in items:
                        log_alert(atype.upper(), item[1] if len(item)>1 else "-", str(item))
                # E-posta gönder
                send_email(subject, html)
                print(f"[*] {total} uyarı tek e-postada gönderildi")
        else:
            print(f"[*] {datetime.now().strftime('%H:%M:%S')} — Yeni uyarı yok")

        time.sleep(ALERT_INTERVAL)

if __name__ == "__main__":
    monitor_loop()
