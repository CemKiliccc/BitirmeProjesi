import sqlite3
import json
import datetime
import threading
import time
from collections import Counter

DB = "/app/honeypot.db"

class ThreatFeedbackLoop:
    def __init__(self):
        self._init_db()
        self.known_patterns = self._load_patterns()
        print(f"[FEEDBACK] {len(self.known_patterns)} bilinen patern yüklendi")

    def _init_db(self):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS threat_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern_type TEXT,
                pattern_value TEXT UNIQUE,
                frequency INTEGER DEFAULT 1,
                first_seen TEXT,
                last_seen TEXT,
                threat_level TEXT DEFAULT 'low',
                auto_added INTEGER DEFAULT 1
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS feedback_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                event_type TEXT,
                description TEXT,
                impact TEXT
            )
        """)
        conn.commit()
        conn.close()

    def _load_patterns(self):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("SELECT pattern_type, pattern_value, frequency FROM threat_patterns")
        patterns = {}
        for ptype, pval, freq in cur.fetchall():
            if ptype not in patterns:
                patterns[ptype] = {}
            patterns[ptype][pval] = freq
        conn.close()
        return patterns

    def analyze_and_update(self):
        """Yeni saldırı paternlerini tespit et ve sistemi güncelle"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        updates = []

        # 1. En sık kullanılan parolaları öğren
        cur.execute("""
            SELECT password, COUNT(*) as cnt
            FROM sessions
            GROUP BY password
            HAVING cnt >= 2
            ORDER BY cnt DESC LIMIT 20
        """)
        new_passwords = []
        for pwd, cnt in cur.fetchall():
            threat = "high" if cnt >= 5 else "medium" if cnt >= 3 else "low"
            result = self._update_pattern("password", pwd, cnt, threat)
            if result == "new":
                new_passwords.append(pwd)
                updates.append(f"Yeni parola paterni: '{pwd}' ({cnt} kez)")

        # 2. En sık kullanılan komutları öğren
        cur.execute("""
            SELECT command, COUNT(*) as cnt
            FROM commands
            WHERE command != ''
            GROUP BY command
            HAVING cnt >= 2
            ORDER BY cnt DESC LIMIT 20
        """)
        new_commands = []
        for cmd, cnt in cur.fetchall():
            threat = "high" if cmd in ["wget","curl","nc","cat /etc/passwd"] else "medium"
            result = self._update_pattern("command", cmd, cnt, threat)
            if result == "new":
                new_commands.append(cmd)
                updates.append(f"Yeni komut paterni: '{cmd}' ({cnt} kez)")

        # 3. Saldırgan IP paternlerini öğren
        cur.execute("""
            SELECT src_ip, COUNT(*) as cnt, protocol
            FROM sessions
            GROUP BY src_ip
            HAVING cnt >= 3
            ORDER BY cnt DESC LIMIT 10
        """)
        for ip, cnt, proto in cur.fetchall():
            threat = "critical" if cnt >= 10 else "high" if cnt >= 5 else "medium"
            result = self._update_pattern("ip", ip, cnt, threat)
            if result == "new":
                updates.append(f"Yeni saldırgan IP: {ip} ({cnt} bağlantı)")

        # 4. HTTP saldırı paternlerini öğren
        try:
            cur.execute("""
                SELECT path, COUNT(*) as cnt
                FROM http_sessions
                GROUP BY path
                HAVING cnt >= 2
                ORDER BY cnt DESC LIMIT 10
            """)
            for path, cnt in cur.fetchall():
                result = self._update_pattern("http_path", path, cnt, "medium")
                if result == "new":
                    updates.append(f"Yeni HTTP hedef yolu: '{path}' ({cnt} kez)")
        except: pass

        # 5. Yeni parolaları honeypot'a ekle (geri besleme)
        if new_passwords:
            self._update_honeypot_passwords(new_passwords)

        # 6. Güncellemeleri logla
        if updates:
            self._log_feedback("pattern_update",
                f"{len(updates)} yeni patern öğrenildi",
                "\n".join(updates))
            print(f"[FEEDBACK] {len(updates)} yeni patern öğrenildi")
            for u in updates:
                print(f"  [+] {u}")

        conn.close()
        return updates

    def _update_pattern(self, ptype, pval, freq, threat):
        """Paterni DB'ye ekle veya güncelle"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        now = datetime.datetime.now().isoformat()

        cur.execute("SELECT id, frequency FROM threat_patterns WHERE pattern_type=? AND pattern_value=?",
                    (ptype, pval))
        existing = cur.fetchone()

        if existing:
            cur.execute("""
                UPDATE threat_patterns
                SET frequency=?, last_seen=?, threat_level=?
                WHERE id=?
            """, (freq, now, threat, existing[0]))
            result = "updated"
        else:
            cur.execute("""
                INSERT INTO threat_patterns VALUES (NULL,?,?,?,?,?,?,1)
            """, (ptype, pval, freq, now, now, threat))
            result = "new"

        conn.commit()
        conn.close()
        return result

    def _update_honeypot_passwords(self, new_passwords):
        """Yeni parolaları honeypot zayıf parola listesine ekle"""
        weak_file = "/home/vboxuser/honeypot/learned_passwords.json"
        try:
            try:
                with open(weak_file, 'r') as f:
                    existing = json.load(f)
            except:
                existing = []

            added = [p for p in new_passwords if p not in existing]
            if added:
                existing.extend(added)
                with open(weak_file, 'w') as f:
                    json.dump(existing, f)
                print(f"  [FEEDBACK] {len(added)} yeni parola öğrenildi: {added}")
                self._log_feedback("honeypot_update",
                    f"{len(added)} yeni zayıf parola öğrenildi",
                    f"Eklenen parolalar: {added}")
        except Exception as e:
            print(f"  [FEEDBACK ERR] {e}")

    def _log_feedback(self, event_type, description, impact):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("INSERT INTO feedback_log VALUES (NULL,?,?,?,?)",
            (datetime.datetime.now().isoformat(), event_type, description, impact))
        conn.commit()
        conn.close()

    def get_stats(self):
        """Dashboard için istatistik"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        stats = {}
        try:
            cur.execute("SELECT COUNT(*) FROM threat_patterns"); stats["total"] = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM threat_patterns WHERE pattern_type='password'"); stats["passwords"] = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM threat_patterns WHERE pattern_type='command'"); stats["commands"] = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM threat_patterns WHERE pattern_type='ip'"); stats["ips"] = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM feedback_log"); stats["feedback_count"] = cur.fetchone()[0]
            cur.execute("SELECT pattern_value, frequency FROM threat_patterns WHERE pattern_type='password' ORDER BY frequency DESC LIMIT 5")
            stats["top_passwords"] = [{"pwd":r[0],"cnt":r[1]} for r in cur.fetchall()]
            cur.execute("SELECT timestamp,event_type,description FROM feedback_log ORDER BY timestamp DESC LIMIT 5")
            stats["recent_feedback"] = [{"ts":r[0],"type":r[1],"desc":r[2]} for r in cur.fetchall()]
        except Exception as e:
            print(f"[FEEDBACK STATS ERR] {e}")
        conn.close()
        return stats

    def start_loop(self, interval=60):
        """Periyodik geri besleme döngüsü"""
        def loop():
            print(f"[FEEDBACK] Geri besleme döngüsü başlatıldı ({interval}s)")
            while True:
                time.sleep(interval)
                try:
                    self.analyze_and_update()
                    self.known_patterns = self._load_patterns()
                except Exception as e:
                    print(f"[FEEDBACK ERR] {e}")
        t = threading.Thread(target=loop, daemon=True)
        t.start()

# Global instance
feedback_loop = ThreatFeedbackLoop()

if __name__ == "__main__":
    print("\n=== TEHDİT İSTİHBARATI GERİ BESLEME DÖNGÜSÜ ===\n")
    updates = feedback_loop.analyze_and_update()
    print(f"\n[✓] {len(updates)} güncelleme yapıldı")
    stats = feedback_loop.get_stats()
    print(f"\nİstatistikler:")
    print(f"  Toplam patern: {stats.get('total', 0)}")
    print(f"  Öğrenilen parola: {stats.get('passwords', 0)}")
    print(f"  Öğrenilen komut: {stats.get('commands', 0)}")
    print(f"  Takip edilen IP: {stats.get('ips', 0)}")
    print(f"\nEn sık parolalar:")
    for p in stats.get('top_passwords', []):
        print(f"  '{p['pwd']}' — {p['cnt']} kez")
