import sqlite3
import json
import datetime
import threading
import time

DB = "/app/honeypot.db"

# Adaptasyon kuralları — saldırgan davranışına göre sistem tepkisi
ADAPTATION_RULES = {
    # Kural 1: Brute-force yapıyorsa daha fazla deneme hakkı ver, daha fazla veri topla
    "brute_force": {
        "trigger": lambda cmds, attempts: attempts >= 3,
        "response": "extended_session",
        "description": "Brute-force tespit edildi — oturum uzatıldı, daha fazla veri topla"
    },
    # Kural 2: Keşif yapıyorsa daha zengin sahte ortam sun
    "reconnaissance": {
        "trigger": lambda cmds, attempts: sum(1 for c in cmds if c in ["ls","ps","whoami","id","uname","netstat"]) >= 3,
        "response": "rich_environment",
        "description": "Keşif tespit edildi — zengin sahte ortam sunuluyor"
    },
    # Kural 3: Dosya indirmeye çalışıyorsa sahte dosya sun
    "download_attempt": {
        "trigger": lambda cmds, attempts: any(c in ["wget","curl"] for c in cmds),
        "response": "fake_download",
        "description": "İndirme girişimi — sahte dosya sunuluyor"
    },
    # Kural 4: Kimlik bilgisi çalmaya çalışıyorsa sahte bilgi sun
    "credential_harvest": {
        "trigger": lambda cmds, attempts: any(c in ["cat /etc/passwd","cat /etc/shadow"] for c in cmds),
        "response": "fake_credentials",
        "description": "Kimlik bilgisi çalma girişimi — sahte veriler sunuluyor"
    },
    # Kural 5: Tehlikeli komut çalıştırıyorsa sistemi yavaşlat
    "dangerous_execution": {
        "trigger": lambda cmds, attempts: any(c in ["nc","ncat","bash -i","python -c"] for c in cmds),
        "response": "slow_response",
        "description": "Tehlikeli komut — yanıt yavaşlatıldı, saldırgan oyalanıyor"
    },
}

# Adaptif yanıtlar — saldırgan profiline göre farklı sahte içerik
ADAPTIVE_RESPONSES = {
    "extended_session": {
        # Brute-force yapana daha uzun oturum
        "welcome": "Welcome to Ubuntu 22.04.3 LTS — System ready\n",
        "delay": 0.5,
        "extra_files": ["backup.tar.gz", "passwords.txt", "config.bak"],
    },
    "rich_environment": {
        # Keşif yapana daha zengin ortam
        "welcome": "Welcome to Ubuntu 22.04.3 LTS — Production Server\n",
        "delay": 0.2,
        "extra_files": ["database.sql", "api_keys.txt", "users.csv", "financial_data.xlsx"],
    },
    "fake_download": {
        # İndirme denemesine sahte dosya
        "wget_response": "Connecting to malware-c2.example.com... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 45231 (44K) [application/octet-stream]\nSaving to: 'update.sh'\nupdate.sh 100%[===================>] 44.17K  --.-KB/s in 0.1s",
        "curl_response": "  % Total    % Received % Xferd  Average Speed   Time\n100 45231  100 45231    0     0   441k      0 --:--:-- 0:00:00 --:--:--  441k",
    },
    "fake_credentials": {
        # Kimlik bilgisi çalmaya sahte veriler
        "passwd_extra": "\nmysql:x:1001:1001:MySQL Server:/var/lib/mysql:/bin/bash\nwww-data:x:1002:1002:Web Admin:/var/www:/bin/bash\nbackup:x:1003:1003:Backup User:/home/backup:/bin/bash",
        "shadow_extra": "\nmysql:$6$rounds=50000$fake$hashedpassword1:19000:0:99999:7:::\nwww-data:$6$rounds=50000$fake$hashedpassword2:19000:0:99999:7:::",
    },
    "slow_response": {
        # Tehlikeli komuta yavaş yanıt — saldırganı oyala
        "delay": 3.0,
        "message": "bash: nc: command not found",
    },
}

class AdaptiveEngine:
    def __init__(self):
        self.session_profiles = {}  # IP bazlı saldırgan profili
        self.adaptations = {}       # Aktif adaptasyonlar
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS attacker_profiles (
                src_ip TEXT PRIMARY KEY,
                first_seen TEXT,
                last_seen TEXT,
                total_attempts INTEGER DEFAULT 0,
                commands_used TEXT DEFAULT '[]',
                behavior_type TEXT DEFAULT 'unknown',
                adaptation_applied TEXT DEFAULT 'none',
                threat_level TEXT DEFAULT 'low',
                fingerprint TEXT DEFAULT '{}'
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS adaptations_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                trigger_rule TEXT,
                adaptation TEXT,
                description TEXT
            )
        """)
        conn.commit()
        conn.close()

    def update_profile(self, src_ip, username, password, commands):
        """Saldırgan profilini güncelle"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()

        # Mevcut profil var mı?
        cur.execute("SELECT * FROM attacker_profiles WHERE src_ip=?", (src_ip,))
        existing = cur.fetchone()

        now = datetime.datetime.now().isoformat()

        if existing:
            # Güncelle
            existing_cmds = json.loads(existing[4] or '[]')
            existing_cmds.extend(commands)
            existing_cmds = list(set(existing_cmds))  # Tekrarları kaldır

            cur.execute("""
                UPDATE attacker_profiles
                SET last_seen=?, total_attempts=total_attempts+1,
                    commands_used=?
                WHERE src_ip=?
            """, (now, json.dumps(existing_cmds), src_ip))
        else:
            # Yeni profil
            cur.execute("""
                INSERT INTO attacker_profiles VALUES (?,?,?,?,?,?,?,?,?)
            """, (src_ip, now, now, 1, json.dumps(commands),
                  'unknown', 'none', 'low', '{}'))

        conn.commit()

        # Profili oku
        cur.execute("SELECT * FROM attacker_profiles WHERE src_ip=?", (src_ip,))
        profile = cur.fetchone()
        conn.close()

        return {
            "src_ip": profile[0],
            "first_seen": profile[1],
            "last_seen": profile[2],
            "total_attempts": profile[3],
            "commands": json.loads(profile[4] or '[]'),
            "behavior": profile[5],
            "adaptation": profile[6],
            "threat_level": profile[7],
        }

    def analyze_behavior(self, src_ip, commands, attempts):
        """Davranış analizi ve adaptasyon kararı"""
        triggered_rules = []

        for rule_name, rule in ADAPTATION_RULES.items():
            try:
                if rule["trigger"](commands, attempts):
                    triggered_rules.append(rule_name)
            except: pass

        if not triggered_rules:
            return None, None

        # En öncelikli kuralı seç
        priority = ["dangerous_execution", "credential_harvest",
                    "download_attempt", "reconnaissance", "brute_force"]

        for p in priority:
            if p in triggered_rules:
                adaptation = ADAPTATION_RULES[p]["response"]
                description = ADAPTATION_RULES[p]["description"]
                self._log_adaptation(src_ip, p, adaptation, description)
                self._update_profile_adaptation(src_ip, p, adaptation)
                return adaptation, description

        return None, None

    def _log_adaptation(self, src_ip, rule, adaptation, description):
        """Adaptasyonu logla"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("INSERT INTO adaptations_log VALUES (NULL,?,?,?,?,?)",
            (datetime.datetime.now().isoformat(), src_ip, rule, adaptation, description))
        conn.commit()
        conn.close()
        print(f"  [ADAPT] {src_ip} → {adaptation} ({description})")

    def _update_profile_adaptation(self, src_ip, behavior, adaptation):
        """Profil adaptasyonunu güncelle"""
        threat_map = {
            "dangerous_execution": "critical",
            "credential_harvest": "high",
            "download_attempt": "high",
            "reconnaissance": "medium",
            "brute_force": "medium",
        }
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""
            UPDATE attacker_profiles
            SET behavior_type=?, adaptation_applied=?, threat_level=?
            WHERE src_ip=?
        """, (behavior, adaptation, threat_map.get(behavior, "low"), src_ip))
        conn.commit()
        conn.close()

    def get_adaptive_response(self, command, src_ip, session_commands):
        """Komuta adaptif yanıt üret"""
        # Saldırgan profilini al
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("SELECT adaptation_applied, total_attempts FROM attacker_profiles WHERE src_ip=?", (src_ip,))
        profile = cur.fetchone()
        conn.close()

        if not profile:
            return None, 0

        adaptation = profile[0]
        attempts = profile[1]

        response_data = ADAPTIVE_RESPONSES.get(adaptation, {})

        # Adaptif gecikmé
        delay = response_data.get("delay", 0)

        # Komuta özel yanıt
        if command == "ls" and adaptation == "rich_environment":
            extra = " ".join(response_data.get("extra_files", []))
            return f"bin boot dev etc home lib mnt opt proc root run srv sys tmp usr var {extra}", delay

        elif command == "ls" and adaptation == "extended_session":
            extra = " ".join(response_data.get("extra_files", []))
            return f"bin boot dev etc home lib mnt opt proc root run srv sys tmp usr var {extra}", delay

        elif command == "wget" and adaptation == "fake_download":
            return response_data.get("wget_response", ""), delay

        elif command == "curl" and adaptation == "fake_download":
            return response_data.get("curl_response", ""), delay

        elif command == "cat /etc/passwd" and adaptation == "fake_credentials":
            base = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
            extra = response_data.get("passwd_extra", "")
            return base + extra, delay

        elif adaptation == "slow_response":
            return response_data.get("message", f"bash: {command}: command not found"), delay

        return None, delay

    def get_all_profiles(self):
        """Tüm saldırgan profillerini döndür"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("SELECT * FROM attacker_profiles ORDER BY last_seen DESC")
        rows = cur.fetchall()
        conn.close()
        return [
            {
                "src_ip": r[0], "first_seen": r[1], "last_seen": r[2],
                "total_attempts": r[3], "commands": json.loads(r[4] or '[]'),
                "behavior": r[5], "adaptation": r[6], "threat_level": r[7]
            }
            for r in rows
        ]

    def get_recent_adaptations(self, limit=10):
        """Son adaptasyonları döndür"""
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("SELECT * FROM adaptations_log ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        conn.close()
        return [
            {
                "id": r[0], "timestamp": r[1], "src_ip": r[2],
                "rule": r[3], "adaptation": r[4], "description": r[5]
            }
            for r in rows
        ]

# Global adaptasyon motoru
adaptive_engine = AdaptiveEngine()
print("[ADAPT] Adaptif Honeypot Motoru başlatıldı")

if __name__ == "__main__":
    # Test
    print("\n=== ADAPTİF HONEYPOT TEST ===\n")

    # Test senaryosu 1: Brute-force
    profile = adaptive_engine.update_profile("192.168.1.1", "admin", "1234", [])
    for i in range(5):
        adaptive_engine.update_profile("192.168.1.1", "admin", f"pass{i}", [])
    adaptation, desc = adaptive_engine.analyze_behavior("192.168.1.1", [], 5)
    print(f"Brute-force → Adaptasyon: {adaptation}")
    print(f"Açıklama: {desc}")

    # Test senaryosu 2: Keşif
    cmds = ["ls", "whoami", "id", "uname", "ps", "netstat"]
    adaptive_engine.update_profile("192.168.1.2", "root", "toor", cmds)
    adaptation, desc = adaptive_engine.analyze_behavior("192.168.1.2", cmds, 1)
    print(f"\nKeşif → Adaptasyon: {adaptation}")
    print(f"Açıklama: {desc}")

    # Test senaryosu 3: İndirme
    cmds = ["ls", "wget"]
    adaptive_engine.update_profile("192.168.1.3", "admin", "admin", cmds)
    adaptation, desc = adaptive_engine.analyze_behavior("192.168.1.3", cmds, 1)
    print(f"\nİndirme → Adaptasyon: {adaptation}")
    print(f"Açıklama: {desc}")

    print("\n[✓] Test tamamlandı!")
    print("\nSon adaptasyonlar:")
    for a in adaptive_engine.get_recent_adaptations():
        print(f"  {a['src_ip']} → {a['adaptation']} ({a['rule']})")
