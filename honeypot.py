import socket
import threading
import datetime
import json
import uuid
import sqlite3
import time
from ml_detector import analyze_session, start_auto_train
from adaptive_honeypot import adaptive_engine
from threat_feedback import feedback_loop

HOST = "0.0.0.0"
PORT = 2323
DB = "/app/honeypot.db"
BRUTE_THRESHOLD = 10
BRUTE_WINDOW = 5

FAKE_RESPONSES = {
    "ls":      "bin  boot  dev  etc  home  lib  media  mnt  opt  proc  root  run  srv  sys  tmp  usr  var",
    "ls -la":  "total 64\ndrwxr-xr-x 18 root root 4096 Apr 13 10:00 .\ndrwxr-xr-x 18 root root 4096 Apr 13 10:00 ..\ndrwxr-xr-x  2 root root 4096 Apr 13 10:00 bin",
    "pwd":     "/root",
    "whoami":  "root",
    "id":      "uid=0(root) gid=0(root) groups=0(root)",
    "uname -a":"Linux ubuntu 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "uname":   "Linux",
    "hostname":"ubuntu-server",
    "ifconfig":"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.1.100  netmask 255.255.255.0",
    "ip a":    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>\n    inet 192.168.1.100/24",
    "ps":      "  PID TTY          TIME CMD\n 1234 pts/0    00:00:00 bash\n 1235 pts/0    00:00:00 ps",
    "ps aux":  "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1  37400  5688 ?        Ss   10:00   0:01 /sbin/init\nroot      1234  0.0  0.1  21992  5312 pts/0    Ss   10:01   0:00 bash",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nmysql:x:1001:1001:MySQL:/var/lib/mysql:/bin/bash",
    "cat /etc/shadow": "cat: /etc/shadow: Permission denied",
    "w":       " 10:01:23 up 1 day,  2:34,  1 user,  load average: 0.00\nUSER     TTY      FROM             LOGIN@   IDLE\nroot     pts/0    192.168.1.1      10:01    0.00s",
    "uptime":  " 10:01:23 up 1 day,  2:34,  1 user,  load average: 0.00, 0.01, 0.05",
    "free -m": "              total        used        free\nMem:           7982        1243        6739",
    "df -h":   "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        20G  4.2G   15G  22% /",
    "env":     "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\nHOME=/root\nSHELL=/bin/bash",
    "history": "    1  ls\n    2  cd /tmp\n    3  wget http://192.168.1.1/update.sh\n    4  chmod +x update.sh",
    "crontab -l": "no crontab for root",
    "netstat":   "Active Internet connections\ntcp   0   0 0.0.0.0:22   0.0.0.0:*   LISTEN",
    "netstat -tulpn": "tcp   0   0 0.0.0.0:22   0.0.0.0:*   LISTEN   1234/sshd",
    "ss -tulpn": "Netid State Recv-Q Send-Q Local Address:Port\ntcp LISTEN 0 128 0.0.0.0:22",
    "lsb_release -a": "Distributor ID: Ubuntu\nDescription: Ubuntu 22.04.3 LTS\nRelease: 22.04",
    "last":    "root pts/0 192.168.1.100 Mon Apr 13 09:45  still logged in",
    "mount":   "/dev/sda1 on / type ext4 (rw,relatime)",
    "lsblk":   "NAME MAJ:MIN RM SIZE RO TYPE MOUNTPOINT\nsda 8:0 0 20G 0 disk\n└─sda1 8:1 0 20G 0 part /",
    "sudo -l": "sudo: a password is required",
    "groups":  "root",
    "systemctl status ssh": "● ssh.service - OpenBSD Secure Shell server\n   Active: active (running)",
    "wget":    "wget: missing URL\nUsage: wget [OPTION]... [URL]...",
    "curl":    "curl: try 'curl --help' for more information",
    "nc":      "",
    "ncat":    "",
}

DANGEROUS_CMDS = ["nc", "ncat", "bash -i", "python -c", "perl -e", "ruby -e"]

# blocked_ips artik SQLite'da

import threading as _threading
_db_lock = threading.Lock()

def init_blocked_ips_table():
    with _db_lock:
        conn = sqlite3.connect(DB)
        conn.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                blocked_until TEXT NOT NULL,
                reason TEXT DEFAULT 'brute_force',
                block_count INTEGER DEFAULT 1,
                created_at TEXT DEFAULT (datetime('now'))
            )
        ''')
        conn.commit()
        conn.close()

def is_ip_blocked(ip):
    with _db_lock:
        conn = sqlite3.connect(DB)
        row = conn.execute(
            "SELECT blocked_until FROM blocked_ips WHERE ip = ?", (ip,)
        ).fetchone()
        conn.close()
    if not row:
        return False
    blocked_until = datetime.datetime.fromisoformat(row[0])
    if datetime.datetime.now() < blocked_until:
        return True
    unblock_ip(ip)
    return False

def block_ip(ip, duration_seconds=300):
    end_time = datetime.datetime.now() + datetime.timedelta(seconds=duration_seconds)
    with _db_lock:
        conn = sqlite3.connect(DB)
        conn.execute('''
            INSERT INTO blocked_ips (ip, blocked_until, block_count)
            VALUES (?, ?, 1)
            ON CONFLICT(ip) DO UPDATE SET
                blocked_until = excluded.blocked_until,
                block_count = block_count + 1
        ''', (ip, end_time.isoformat()))
        conn.commit()
        conn.close()

def unblock_ip(ip):
    with _db_lock:
        conn = sqlite3.connect(DB)
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
        conn.commit()
        conn.close()

def get_remaining_block_time(ip):
    with _db_lock:
        conn = sqlite3.connect(DB)
        row = conn.execute(
            "SELECT blocked_until FROM blocked_ips WHERE ip = ?", (ip,)
        ).fetchone()
        conn.close()
    if not row:
        return 0
    blocked_until = datetime.datetime.fromisoformat(row[0])
    return max(0, int((blocked_until - datetime.datetime.now()).total_seconds()))

def cleanup_expired_blocks():
    with _db_lock:
        conn = sqlite3.connect(DB)
        cur = conn.execute("DELETE FROM blocked_ips WHERE blocked_until < datetime('now')")
        deleted = cur.rowcount
        conn.commit()
        conn.close()
    if deleted:
        print(f"[+] {deleted} adet suresi gecmis IP engeli temizlendi")

init_blocked_ips_table()
cleanup_expired_blocks()

blocked_lock = threading.Lock()

def log_countermeasure(ip, action, reason, duration=0):
    try:
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS countermeasures_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, src_ip TEXT,
            action TEXT, reason TEXT, duration INTEGER)""")
        cur.execute("INSERT INTO countermeasures_log VALUES (NULL,?,?,?,?,?)",
            (datetime.datetime.now().isoformat(), ip, action, reason, duration))
        conn.commit()
        conn.close()
    except: pass

def is_blocked(ip):
    return is_ip_blocked(ip)

def do_block(ip, duration=300, reason="brute_force"):
    block_ip(ip, duration_seconds=duration)
    log_countermeasure(ip, "BLOCK", reason, duration)
    print(f"  [CM] {ip} {duration}s engellendi — {reason}")

def get_remaining(ip):
    return get_remaining_block_time(ip)

def check_brute_force(ip):
    try:
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""
            SELECT COUNT(*) FROM sessions
            WHERE src_ip=?
            AND timestamp > datetime('now', ?)
        """, (ip, f'-{BRUTE_WINDOW} minutes'))
        count = cur.fetchone()[0]
        conn.close()
        if count >= BRUTE_THRESHOLD and not is_blocked(ip):
            do_block(ip, duration=300, reason=f"brute_force ({count} deneme/{BRUTE_WINDOW}dk)")
            return True
    except: pass
    return False

def simulate_crash(sid):
    log_countermeasure("system", "CRASH_SIM", "dangerous_command")
    return [
        "\r\n*** KERNEL PANIC - not syncing: Fatal exception ***",
        "CPU: 0 PID: 1234 Comm: bash",
        "Hardware name: Ubuntu Server",
        "Call Trace:",
        "  dump_stack+0x6d/0x8b",
        "  panic+0x101/0x2d0",
        "---[ end Kernel panic ]---",
        "\r\nBaglanti kesildi.",
    ]

def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY, timestamp TEXT, src_ip TEXT,
        username TEXT, password TEXT, protocol TEXT DEFAULT 'Telnet')""")
    cur.execute("""CREATE TABLE IF NOT EXISTS commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
        timestamp TEXT, src_ip TEXT, command TEXT, response TEXT)""")
    conn.commit()
    conn.close()

def log_session(ip, username, password, protocol="Telnet"):
    sid = str(uuid.uuid4())
    ts = datetime.datetime.now().isoformat()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("INSERT OR IGNORE INTO sessions VALUES (?,?,?,?,?,?)",
                (sid, ts, ip, username, password, protocol))
    conn.commit()
    conn.close()
    print(f"[+] {ip} | user:{username} | pass:{password}")
    threading.Thread(target=analyze_session,
                    args=(sid, ip, username, password, protocol), daemon=True).start()
    return sid

def log_command(sid, ip, cmd, resp):
    ts = datetime.datetime.now().isoformat()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("INSERT INTO commands VALUES (NULL,?,?,?,?,?)",
                (sid, ts, ip, cmd, resp))
    conn.commit()
    conn.close()

def fake_shell(conn, addr, sid, username, session_cmds):
    ip = addr[0]
    adaptation, desc = adaptive_engine.analyze_behavior(ip, session_cmds, 1)

    if adaptation == "rich_environment":
        conn.send(b"\r\nWelcome to Ubuntu 22.04.3 LTS (Production Server)\r\n")
        conn.send(b"Last login: Mon Apr 13 09:45:01 2026 from 10.0.0.1\r\n")
        conn.send(b"WARNING: Unauthorized access is prohibited!\r\n\r\n")
    elif adaptation == "extended_session":
        conn.send(b"\r\nWelcome to Ubuntu 22.04.3 LTS\r\n")
        conn.send(b"Last login: Mon Apr 13 09:45:01 2026 from 10.0.0.1\r\n")
        conn.send(b"System has 3 files flagged for backup. Run 'ls' to view.\r\n\r\n")
    else:
        conn.send(b"\r\nWelcome to Ubuntu 22.04.3 LTS\r\n")
        conn.send(b"Last login: Mon Apr 13 09:45:01 2026 from 10.0.0.1\r\n\r\n")

    while True:
        conn.send(b"root@ubuntu:~# ")
        try:
            data = conn.recv(1024)
            if not data:
                break
            cmd = data.decode(errors="ignore").strip()
            if not cmd:
                continue
            if cmd in ["exit", "logout", "quit"]:
                conn.send(b"logout\r\n")
                break

            session_cmds.append(cmd)

            # Tehlikeli komut → sistem çöküşü
            if any(d in cmd for d in DANGEROUS_CMDS):
                print(f"  [CM] Tehlikeli komut: {cmd} — cokus simule ediliyor")
                log_command(sid, ip, cmd, "CRASH_SIMULATED")
                crash_msgs = simulate_crash(sid)
                for msg in crash_msgs:
                    conn.send((msg + "\r\n").encode())
                    time.sleep(0.2)
                break

            # Adaptif yanıt
            adaptive_resp, delay = adaptive_engine.get_adaptive_response(cmd, ip, session_cmds)
            if delay > 0:
                time.sleep(delay)

            if adaptive_resp is not None:
                response = adaptive_resp
                print(f"  [ADAPT] {ip} → {cmd} (adaptif yanit)")
            else:
                response = FAKE_RESPONSES.get(cmd, f"bash: {cmd}: command not found")

            log_command(sid, ip, cmd, response)
            conn.send((response + "\r\n").encode())
            adaptive_engine.analyze_behavior(ip, session_cmds, 1)

        except:
            break

def handle_client(conn, addr):
    ip = addr[0]

    # Engelli IP kontrolü
    if is_blocked(ip):
        remaining = get_remaining(ip)
        msg = f"\r\nConnection refused. Too many attempts. Try again in {remaining}s.\r\n"
        try:
            conn.send(msg.encode())
        except: pass
        print(f"  [CM] {ip} engelli — baglanti reddedildi ({remaining}s kaldi)")
        conn.close()
        return

    session_cmds = []
    try:
        conn.send(b"\r\nUbuntu 22.04 LTS\r\nlogin: ")
        data = conn.recv(1024)
        if not data:
            conn.close()
            return
        username = data.decode(errors="ignore").strip()

        conn.send(b"Password: ")
        data = conn.recv(1024)
        if not data:
            conn.close()
            return
        password = data.decode(errors="ignore").strip()

        sid = log_session(ip, username, password, "Telnet")
        adaptive_engine.update_profile(ip, username, password, session_cmds)
        conn.send(b"\nLogin incorrect\r\n")
        fake_shell(conn, addr, sid, username, session_cmds)

    except:
        pass
    finally:
        if session_cmds:
            adaptive_engine.update_profile(ip, "", "", session_cmds)
            adaptive_engine.analyze_behavior(ip, session_cmds, 1)
            threading.Thread(target=feedback_loop.analyze_and_update, daemon=True).start()
        check_brute_force(ip)
        try:
            conn.close()
        except:
            pass

def start():
    init_db()
    start_auto_train()
    feedback_loop.start_loop(interval=60)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(100)
    print(f"[*] Honeypot dinleniyor: port {PORT}")
    print(f"[*] Adaptif motor, AI, geri besleme ve karsi onlem aktif")
    print(f"[*] Brute-force esigi: {BRUTE_THRESHOLD} baglanti/{BRUTE_WINDOW}dk")
    while True:
        conn, addr = srv.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr))
        t.daemon = True
        t.start()

start()
