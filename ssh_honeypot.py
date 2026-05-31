import socket
import threading
import datetime
import uuid
import sqlite3
from ml_detector import analyze_session, start_auto_train

HOST = "0.0.0.0"
PORT = 2222
DB = "/app/honeypot.db"

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"

def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY, timestamp TEXT, src_ip TEXT,
        username TEXT, password TEXT, protocol TEXT DEFAULT 'Telnet')""")
    conn.commit()
    conn.close()

def log_session(ip, username, password, protocol="SSH"):
    sid = str(uuid.uuid4())
    ts = datetime.datetime.now().isoformat()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    try:
        cur.execute("ALTER TABLE sessions ADD COLUMN protocol TEXT DEFAULT 'Telnet'")
    except: pass
    cur.execute("INSERT OR IGNORE INTO sessions VALUES (?,?,?,?,?,?)",
                (sid, ts, ip, username, password, protocol))
    conn.commit()
    conn.close()
    print(f"[SSH] {ip} | user:{username} | pass:{password}")

    # Anlık ML analizi
    threading.Thread(
        target=analyze_session,
        args=(sid, ip, username, password, protocol),
        daemon=True
    ).start()

    return sid

def handle_client(conn, addr):
    try:
        conn.send(SSH_BANNER)
        conn.recv(1024)
        for attempt in range(3):
            conn.send(b"\r\nlogin as: ")
            username = conn.recv(1024).decode(errors="ignore").strip()
            conn.send(f"{username}@server's password: ".encode())
            password = conn.recv(1024).decode(errors="ignore").strip()
            sid = log_session(addr[0], username, password, "SSH")
            conn.send(b"\r\nAccess denied\r\n")
    except: pass
    finally: conn.close()

def start():
    init_db()
    start_auto_train()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(100)
    print(f"[*] SSH Honeypot dinleniyor: port {PORT}")
    while True:
        conn, addr = srv.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr))
        t.daemon = True
        t.start()

start()
