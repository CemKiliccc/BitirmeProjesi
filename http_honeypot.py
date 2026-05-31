import socket
import threading
import datetime
import uuid
import sqlite3
import json

HOST = "0.0.0.0"
PORT = 8080
DB = "/app/honeypot.db"

PAGES = {
    "/": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h1>It works!</h1><p>Apache/2.4.41 (Ubuntu)</p></body></html>",
    "/admin": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>Admin Login</h2><form method='POST' action='/admin/login'>User:<input name='user'> Pass:<input type='password' name='pass'><input type='submit' value='Login'></form></body></html>",
    "/admin/login": "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>Invalid credentials.</h2></body></html>",
    "/wp-admin": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>WordPress Login</h2><form method='POST' action='/wp-login.php'>User:<input name='log'> Pass:<input type='password' name='pwd'><input type='submit' value='Login'></form></body></html>",
    "/wp-login.php": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><p>Error: Incorrect password.</p></body></html>",
    "/phpmyadmin": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>phpMyAdmin</h2><form method='POST' action='/phpmyadmin/login'>User:<input name='pma_username'> Pass:<input type='password' name='pma_password'><input type='submit' value='Go'></form></body></html>",
    "/phpmyadmin/login": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><p>Access denied.</p></body></html>",
    "/login": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>Login</h2><form method='POST' action='/login'>Email:<input name='email'> Pass:<input type='password' name='password'><input type='submit' value='Sign In'></form></body></html>",
    "/.env": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nDB_HOST=localhost\nDB_USER=admin\nDB_PASS=admin123\nAPP_KEY=base64:abc123\nAPP_ENV=production",
    "/config.php": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n<?php\n$db_host='localhost';\n$db_user='root';\n$db_pass='toor';\n?>",
    "/robots.txt": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nUser-agent: *\nDisallow: /admin/\nDisallow: /.env",
    "default": "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h1>404 Not Found</h1></body></html>",
}

ATTACKS = {
    "sql_injection": ["' or ", "union select", "drop table", "admin'--", "1=1"],
    "path_traversal": ["../", "/etc/passwd", "/etc/shadow", "..%2f"],
    "xss": ["<script>", "javascript:", "onerror=", "alert("],
    "rce": [";ls", ";id", "|id", "cmd=", "system("],
    "scanner": ["sqlmap", "nikto", "masscan", "dirbuster", "gobuster"],
}

def detect(data, method, path):
    found = []
    low = data.lower()
    for atype, patterns in ATTACKS.items():
        for p in patterns:
            if p in low:
                found.append(atype)
                break
    if method == "POST" and any(x in path for x in ["/login", "/admin", "/wp-login", "/phpmyadmin"]):
        found.append("brute_force")
    return list(set(found))

def parse_creds(body):
    user_keys = ["user", "username", "log", "email", "pma_username"]
    pass_keys = ["pass", "password", "pwd", "pma_password"]
    params = {}
    for part in body.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            params[k.lower()] = v
    u = next((params[k] for k in user_keys if k in params), "")
    p = next((params[k] for k in pass_keys if k in params), "")
    return u, p

def log_it(ip, method, path, ua, body, attacks, username, password):
    sid = str(uuid.uuid4())
    ts = datetime.datetime.now().isoformat()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS http_sessions (
        session_id TEXT PRIMARY KEY, timestamp TEXT, src_ip TEXT,
        method TEXT, path TEXT, user_agent TEXT, attacks TEXT,
        body TEXT, username TEXT, password TEXT)""")
    cur.execute("INSERT OR IGNORE INTO http_sessions VALUES (?,?,?,?,?,?,?,?,?,?)",
        (sid, ts, ip, method, path, ua, json.dumps(attacks), body[:200], username, password))
    if method == "POST" and username:
        try:
            cur.execute("INSERT OR IGNORE INTO sessions VALUES (?,?,?,?,?,?)",
                (sid, ts, ip, username, password, "HTTP"))
        except: pass
    conn.commit()
    conn.close()
    atk = f" [!]{','.join(attacks).upper()}" if attacks else ""
    crd = f" {username}:{password}" if username else ""
    print(f"[HTTP] {ip} {method} {path}{atk}{crd}")

def handle(conn, addr):
    try:
        data = conn.recv(8192).decode(errors="ignore")
        if not data:
            return
        lines = data.split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0] if parts else "GET"
        path = parts[1] if len(parts) > 1 else "/"
        ua = ""
        body = ""
        past_headers = False
        for line in lines[1:]:
            if line == "":
                past_headers = True
                continue
            if past_headers:
                body += line
            elif line.lower().startswith("user-agent:"):
                ua = line.split(":", 1)[1].strip()
        attacks = detect(data + body, method, path)
        username, password = parse_creds(body) if method == "POST" else ("", "")
        log_it(addr[0], method, path, ua, body, attacks, username, password)
        base = path.split("?")[0]
        resp = PAGES.get(base, PAGES["default"])
        conn.sendall(resp.encode())
    except Exception as e:
        print(f"[ERR] {e}")
    finally:
        conn.close()

def start():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(100)
    print(f"[*] HTTP Honeypot: port {PORT}")
    while True:
        c, a = srv.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()

start()
