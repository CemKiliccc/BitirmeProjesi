import socket
import threading
import datetime
import sqlite3
import uuid
import time
import re

HOST = "0.0.0.0"
PORT = 2525  # 25 root gerektirir, 2525 kullanıcı portudur
DB   = "/app/honeypot.db"

# Sahte SMTP sunucu banner
BANNER = "220 mail.ubuntu-server.com ESMTP Postfix (Ubuntu)\r\n"

# SMTP komut yanıtları
RESPONSES = {
    "EHLO": "250-mail.ubuntu-server.com Hello\r\n250-SIZE 52428800\r\n250-STARTTLS\r\n250-AUTH LOGIN PLAIN\r\n250 HELP\r\n",
    "HELO": "250 mail.ubuntu-server.com\r\n",
    "MAIL": "250 2.1.0 Ok\r\n",
    "RCPT": "250 2.1.5 Ok\r\n",
    "DATA": "354 End data with <CR><LF>.<CR><LF>\r\n",
    "QUIT": "221 2.0.0 Bye\r\n",
    "AUTH": "235 2.7.0 Authentication successful\r\n",
    "RSET": "250 2.0.0 Ok\r\n",
    "NOOP": "250 2.0.0 Ok\r\n",
    "VRFY": "252 2.0.0 Cannot verify\r\n",
}

def init_smtp_table():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS smtp_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            timestamp TEXT,
            src_ip TEXT,
            mail_from TEXT,
            rcpt_to TEXT,
            subject TEXT,
            body TEXT,
            is_spam INTEGER DEFAULT 0,
            spam_score INTEGER DEFAULT 0,
            auth_attempted INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

def detect_spam(mail_from, rcpt_to, subject, body):
    """Basit spam tespiti — puan tabanlı"""
    score = 0
    indicators = []

    # Kucuk harf kontrolu
    spam_keywords = [
        "viagra", "casino", "lottery", "winner", "million dollar",
        "click here", "free money", "make money fast", "100% free",
        "urgent", "act now", "limited time", "congratulations",
        "you have been selected", "bank account", "wire transfer",
        "nigerian", "prince", "inheritance"
    ]
    text = (subject + " " + body).lower()
    for kw in spam_keywords:
        if kw in text:
            score += 20
            indicators.append(f"keyword:{kw}")

    # Cok alici
    if len(rcpt_to.split(",")) > 5:
        score += 30
        indicators.append("bulk_recipients")

    # Sahte gonderen
    if "@" not in mail_from or mail_from.count("@") > 1:
        score += 25
        indicators.append("invalid_sender")

    # HTML spam belirtisi
    if "<html" in body.lower() and "unsubscribe" in body.lower():
        score += 15
        indicators.append("html_spam")

    # Cok buyuk mesaj
    if len(body) > 10000:
        score += 10
        indicators.append("large_body")

    is_spam = score >= 40
    return is_spam, score, indicators

def log_smtp_session(ip, mail_from, rcpt_to, subject, body, auth_attempted):
    sid = str(uuid.uuid4())
    ts  = datetime.datetime.now().isoformat()
    is_spam, score, indicators = detect_spam(mail_from, rcpt_to, subject, body)

    conn = sqlite3.connect(DB)
    conn.execute("""
        INSERT INTO smtp_sessions
        (session_id, timestamp, src_ip, mail_from, rcpt_to, subject, body, is_spam, spam_score, auth_attempted)
        VALUES (?,?,?,?,?,?,?,?,?,?)
    """, (sid, ts, ip, mail_from, rcpt_to, subject, body[:2000], int(is_spam), score, int(auth_attempted)))
    conn.commit()
    conn.close()

    tag = "🚨 SPAM" if is_spam else "✓ NORMAL"
    print(f"[SMTP] {ip} | {mail_from} → {rcpt_to} | Skor:{score} {tag}")
    if indicators:
        print(f"  [SPAM] Gostergeler: {', '.join(indicators)}")
    return sid

def handle_smtp(conn, addr):
    ip = addr[0]
    mail_from = ""
    rcpt_to   = ""
    subject   = ""
    body      = ""
    auth_attempted = False
    in_data   = False
    data_lines = []

    try:
        conn.settimeout(30)
        conn.send(BANNER.encode())

        while True:
            data = conn.recv(8192)
            if not data:
                break

            line = data.decode(errors="ignore").strip()
            if not line:
                continue

            cmd = line.split()[0].upper() if line.split() else ""

            # DATA modunda mail icerigi al
            if in_data:
                data_lines.append(line)
                # Bitis isaretini kontrol et
                full = "\n".join(data_lines)
                if full.endswith("\n.") or line == ".":
                    in_data = False
                    # Subject ayikla
                    for dl in data_lines:
                        if dl.lower().startswith("subject:"):
                            subject = dl[8:].strip()
                            break
                    body = full
                    data_lines = []
                    conn.send("250 2.0.0 Ok: queued\r\n".encode())
                    log_smtp_session(ip, mail_from, rcpt_to, subject, body, auth_attempted)
                continue

            # SMTP komutlari
            if cmd == "EHLO" or cmd == "HELO":
                conn.send(RESPONSES[cmd].encode())

            elif cmd == "MAIL":
                # MAIL FROM:<ornek@test.com>
                match = re.search(r'<([^>]+)>', line)
                if match:
                    mail_from = match.group(1)
                conn.send(RESPONSES["MAIL"].encode())

            elif cmd == "RCPT":
                # RCPT TO:<hedef@test.com>
                match = re.search(r'<([^>]+)>', line)
                if match:
                    if rcpt_to:
                        rcpt_to += "," + match.group(1)
                    else:
                        rcpt_to = match.group(1)
                conn.send(RESPONSES["RCPT"].encode())

            elif cmd == "DATA":
                in_data = True
                conn.send(RESPONSES["DATA"].encode())

            elif cmd == "AUTH":
                auth_attempted = True
                # Base64 yaniti bekle
                conn.send("334 VXNlcm5hbWU6\r\n".encode())  # "Username:" base64
                conn.recv(1024)
                conn.send("334 UGFzc3dvcmQ6\r\n".encode())  # "Password:" base64
                cred_data = conn.recv(1024)
                # Kimlik bilgisini logla (base64 decode)
                import base64
                try:
                    creds = base64.b64decode(cred_data.decode().strip()).decode()
                    print(f"  [SMTP] AUTH girisim: {ip} | Kimlik: {creds[:50]}")
                except:
                    pass
                conn.send(RESPONSES["AUTH"].encode())

            elif cmd == "QUIT":
                conn.send(RESPONSES["QUIT"].encode())
                break

            elif cmd in RESPONSES:
                conn.send(RESPONSES[cmd].encode())

            else:
                conn.send("500 5.5.2 Error: bad syntax\r\n".encode())

    except Exception as e:
        pass
    finally:
        try:
            conn.close()
        except:
            pass

def start_smtp():
    init_smtp_table()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(50)
    print(f"[*] SMTP Honeypot dinleniyor: port {PORT}")
    print(f"[*] Spam tespiti aktif (puan tabanlı)")

    while True:
        conn, addr = srv.accept()
        t = threading.Thread(target=handle_smtp, args=(conn, addr))
        t.daemon = True
        t.start()

if __name__ == "__main__":
    start_smtp()
