import socket
import threading
import datetime
import uuid
import sqlite3
import json

HOST = "0.0.0.0"
PORT = 2121
DB = "/app/honeypot.db"

FTP_RESPONSES = {
    "USER": "331 Password required for {arg}\r\n",
    "QUIT": "221 Goodbye.\r\n",
    "SYST": "215 UNIX Type: L8\r\n",
    "FEAT": "211-Features:\r\n PASV\r\n SIZE\r\n MDTM\r\n211 End\r\n",
    "PWD":  '257 "/" is current directory\r\n',
    "TYPE": "200 Type set to {arg}\r\n",
    "PASV": "227 Entering Passive Mode (127,0,0,1,196,10)\r\n",
    "LIST": "150 Here comes the directory listing.\r\n226 Directory send OK.\r\n",
    "CWD":  "250 Directory successfully changed.\r\n",
    "MKD":  "550 Permission denied.\r\n",
    "RMD":  "550 Permission denied.\r\n",
    "DELE": "550 Permission denied.\r\n",
    "STOR": "550 Permission denied.\r\n",
    "RETR": "550 Failed to open file.\r\n",
    "SIZE": "213 1024\r\n",
    "NOOP": "200 NOOP ok.\r\n",
    "STAT": "211-FTP server status:\r\n Connected\r\n211 End\r\n",
    "HELP": "214 Help OK.\r\n",
}

DANGEROUS = ["STOR", "DELE", "RMD", "MKD", "APPE", "RNFR", "RNTO"]

def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS ftp_sessions (
        session_id TEXT PRIMARY KEY, timestamp TEXT, src_ip TEXT,
        username TEXT, password TEXT, commands TEXT, attempts INTEGER)""")
    conn.commit()
    conn.close()

def log_session(ip, username, password, commands, attempts):
    sid = str(uuid.uuid4())
    ts = datetime.datetime.now().isoformat()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("INSERT OR IGNORE INTO ftp_sessions VALUES (?,?,?,?,?,?,?)",
        (sid, ts, ip, username, password, json.dumps(commands), attempts))
    try:
        cur.execute("INSERT OR IGNORE INTO sessions VALUES (?,?,?,?,?,?)",
            (sid, ts, ip, username, password, "FTP"))
    except:
        pass
    conn.commit()
    conn.close()
    print(f"[FTP] {ip} | user:{username} | pass:{password} | cmds:{len(commands)}")

def handle_client(conn, addr):
    ip = addr[0]
    username = ""
    password = ""
    commands = []
    attempts = 0
    try:
        conn.send(b"220 ProFTPD 1.3.5e Server (Debian) [127.0.0.1]\r\n")
        buf = ""
        while True:
            try:
                chunk = conn.recv(1024).decode(errors="ignore")
                if not chunk:
                    break
                buf += chunk
                while "\r\n" in buf:
                    line, buf = buf.split("\r\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split(" ", 1)
                    cmd = parts[0].upper()
                    arg = parts[1] if len(parts) > 1 else ""
                    commands.append(f"{cmd} {arg}".strip())
                    print(f"  [FTP] {ip} → {cmd} {arg}")
                    if cmd == "USER":
                        username = arg
                        conn.send(f"331 Password required for {arg}\r\n".encode())
                    elif cmd == "PASS":
                        password = arg
                        attempts += 1
                        if attempts >= 3:
                            conn.send(b"230 Login successful.\r\n")
                        else:
                            conn.send(b"530 Login incorrect.\r\n")
                    elif cmd == "QUIT":
                        conn.send(b"221 Goodbye.\r\n")
                        raise Exception("quit")
                    elif cmd in FTP_RESPONSES:
                        resp = FTP_RESPONSES[cmd]
                        if "{arg}" in resp:
                            resp = resp.format(arg=arg)
                        conn.send(resp.encode())
                        if cmd in DANGEROUS:
                            print(f"  [FTP DANGER] {ip} → {cmd} {arg}")
                    else:
                        conn.send(f"500 Unknown command '{cmd}'.\r\n".encode())
            except Exception as e:
                break
    except:
        pass
    finally:
        if username:
            log_session(ip, username, password, commands, attempts)
        conn.close()

def start():
    init_db()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(100)
    print(f"[*] FTP Honeypot: port {PORT}")
    while True:
        c, a = srv.accept()
        threading.Thread(target=handle_client, args=(c, a), daemon=True).start()

start()
