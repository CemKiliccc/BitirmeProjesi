import sqlite3
import datetime
import threading
import time

DB = "/home/vboxuser/honeypot/honeypot.db"

class CountermeasureEngine:
    def __init__(self):
        self.blocked_ips = {}
        self.fake_ports = {}
        self.crashed_sessions = set()
        self._init_db()
        print("[CM] Karsi Onlem Motoru baslatildi")

    def _init_db(self):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS countermeasures_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, src_ip TEXT,
            action TEXT, reason TEXT, duration INTEGER
        )""")
        conn.commit()
        conn.close()

    def _log(self, ip, action, reason, duration=0):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("INSERT INTO countermeasures_log VALUES (NULL,?,?,?,?,?)",
            (datetime.datetime.now().isoformat(), ip, action, reason, duration))
        conn.commit()
        conn.close()
        print(f"  [CM] {ip} → {action} ({reason})")

    def is_blocked(self, ip):
        if ip in self.blocked_ips:
            if datetime.datetime.now() < self.blocked_ips[ip]:
                return True
            else:
                del self.blocked_ips[ip]
        return False

    def block_ip(self, ip, duration=300, reason="brute_force"):
        end_time = datetime.datetime.now() + datetime.timedelta(seconds=duration)
        self.blocked_ips[ip] = end_time
        self._log(ip, "BLOCK", reason, duration)
        print(f"  [CM] {ip} {duration}s engellendi — {reason}")

    def check_brute_force(self, ip):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""
            SELECT COUNT(*) FROM sessions
            WHERE src_ip=?
            AND timestamp > datetime('now', '-5 minutes')
        """, (ip,))
        count = cur.fetchone()[0]
        conn.close()
        if count >= 5 and not self.is_blocked(ip):
            self.block_ip(ip, duration=300, reason=f"brute_force ({count} deneme/5dk)")
            return True
        return False

    def simulate_crash(self, session_id):
        self.crashed_sessions.add(session_id)
        self._log("system", "CRASH_SIM", "dangerous_command", 0)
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

    def open_fake_ports(self, ip):
        fake = [21, 23, 25, 80, 443, 3306, 5432, 6379, 8080, 8443]
        self.fake_ports[ip] = fake
        self._log(ip, "FAKE_PORTS", "port_scan_detected", 0)
        return fake

    def get_block_response(self, ip):
        remaining = 0
        if ip in self.blocked_ips:
            remaining = int((self.blocked_ips[ip] - datetime.datetime.now()).total_seconds())
        return f"Connection refused. Too many attempts. Try again in {remaining}s."

    def get_stats(self):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        try:
            cur.execute("SELECT COUNT(*) FROM countermeasures_log"); total = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM countermeasures_log WHERE action='BLOCK'"); blocks = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM countermeasures_log WHERE action='CRASH_SIM'"); crashes = cur.fetchone()[0]
            cur.execute("SELECT timestamp,src_ip,action,reason FROM countermeasures_log ORDER BY timestamp DESC LIMIT 10")
            recent = [{"ts":r[0],"ip":r[1],"action":r[2],"reason":r[3]} for r in cur.fetchall()]
        except:
            total=0; blocks=0; crashes=0; recent=[]
        conn.close()
        return {
            "total": total, "blocks": blocks, "crashes": crashes,
            "active_blocks": len(self.blocked_ips),
            "blocked_ips": [{"ip":ip,"until":t.strftime("%H:%M:%S")} for ip,t in self.blocked_ips.items()],
            "recent": recent
        }

countermeasure_engine = CountermeasureEngine()

if __name__ == "__main__":
    print("\n=== OTOMATIK KARSI ONLEM TEST ===\n")
    cm = CountermeasureEngine()
    cm.block_ip("192.168.1.100", duration=60, reason="brute_force_test")
    print(f"  Engelli mi: {cm.is_blocked('192.168.1.100')}")
    print(f"  Yanit: {cm.get_block_response('192.168.1.100')}")
    msgs = cm.simulate_crash("test-session")
    for m in msgs[:3]:
        print(f"  {m}")
    stats = cm.get_stats()
    print(f"  Toplam eylem: {stats['total']}")
    print("[✓] Test tamamlandi!")
