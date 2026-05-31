import socket
import time
import random
import sqlite3

HOST = "127.0.0.1"
PORT = 2323
DB   = "/home/vboxuser/honeypot/honeypot.db"

PROFILES = [
    {"user": "root",  "pwd": "123456",   "cmds": []},
    {"user": "admin", "pwd": "admin",    "cmds": ["ls", "whoami", "id"]},
    {"user": "root",  "pwd": "toor",     "cmds": ["ls", "whoami", "uname -a", "ps aux"]},
    {"user": "admin", "pwd": "1234",     "cmds": ["ls", "cat /etc/passwd"]},
    {"user": "root",  "pwd": "password", "cmds": ["ifconfig", "netstat", "ip a"]},
    {"user": "root",  "pwd": "root123",  "cmds": ["ls", "whoami", "wget"]},
    {"user": "user",  "pwd": "123456",   "cmds": []},
    {"user": "root",  "pwd": "test",     "cmds": ["ls", "ps aux", "w"]},
]

def clear_block():
    try:
        conn = sqlite3.connect(DB, timeout=10)
        conn.execute("DELETE FROM blocked_ips WHERE ip=?", (HOST,))
        conn.commit()
        conn.close()
    except:
        pass

def send_session(profile):
    try:
        s = socket.socket()
        s.settimeout(8)
        s.connect((HOST, PORT))

        data = s.recv(1024)
        # Engellendiyse False don
        if b"refused" in data.lower() or b"Connection refused" in data:
            s.close()
            return False

        # Kullanici adi
        s.send((profile["user"] + "\n").encode())
        time.sleep(0.4)
        s.recv(1024)

        # Sifre
        s.send((profile["pwd"] + "\n").encode())
        time.sleep(0.4)
        s.recv(2048)
        time.sleep(0.3)

        # Komutlar
        for cmd in profile["cmds"]:
            try:
                s.recv(2048)
                s.send((cmd + "\n").encode())
                time.sleep(0.4)
            except:
                break

        # Cikis
        try:
            s.recv(2048)
            s.send(b"exit\n")
            time.sleep(0.2)
        except:
            pass

        s.close()
        return True

    except:
        try: s.close()
        except: pass
        return False

def run(total=100):
    print(f"[*] {total} oturum gonderiliyor...")
    success = 0
    failed  = 0

    for i in range(total):
        # Her 8 oturumda engeli temizle
        if i % 8 == 0:
            clear_block()
            time.sleep(0.3)

        profile = random.choice(PROFILES)
        ok = send_session(profile)

        if ok:
            success += 1
        else:
            failed += 1
            # Engellendiyse hemen temizle
            clear_block()
            time.sleep(0.5)

        if (i+1) % 10 == 0:
            print(f"  [{i+1}/{total}] Basarili:{success} Basarisiz:{failed}")

        time.sleep(random.uniform(0.2, 0.5))

    print(f"\n[OK] Tamamlandi!")
    print(f"  Basarili : {success}")
    print(f"  Basarisiz: {failed}")

    # Sonuc
    conn = sqlite3.connect(DB, timeout=10)
    count = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    ml    = conn.execute("SELECT COUNT(*) FROM ml_results").fetchone()[0]
    conn.close()
    print(f"\n  Toplam session : {count}")
    print(f"  Toplam ml_result: {ml}")

if __name__ == "__main__":
    import sys
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    run(n)
