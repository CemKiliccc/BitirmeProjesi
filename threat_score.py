import sqlite3

DB = "/home/vboxuser/honeypot/honeypot.db"

WEAK_PASSWORDS = ["123","1234","password","admin","root","test","guest","123456","qwerty","abc123"]
DANGEROUS_CMDS = ["wget","curl","nc","ncat","bash","sh","python","perl","chmod","rm -rf"]
DISCOVERY_CMDS = ["ls","pwd","whoami","id","uname","hostname","ifconfig","ip a","ps","w","uptime","env","history","cat /etc/passwd","cat /etc/shadow"]

def calculate_score(session_id, password, commands):
    score = 0
    reasons = []

    # Zayıf parola +20
    if password in WEAK_PASSWORDS:
        score += 20
        reasons.append("Zayıf parola kullanımı (+20)")

    # Brute-force — aynı IP'den çok bağlantı
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT src_ip FROM sessions WHERE session_id=?", (session_id,))
    row = cur.fetchone()
    if row:
        ip = row[0]
        cur.execute("SELECT COUNT(*) FROM sessions WHERE src_ip=?", (ip,))
        count = cur.fetchone()[0]
        if count >= 3:
            score += 25
            reasons.append(f"Brute-force ({count} deneme) (+25)")
        elif count >= 2:
            score += 10
            reasons.append(f"Çoklu deneme ({count} deneme) (+10)")

    # Komut analizi
    for cmd in commands:
        if cmd in DANGEROUS_CMDS:
            score += 15
            reasons.append(f"Tehlikeli komut: {cmd} (+15)")
            break
    
    disc_count = sum(1 for c in commands if c in DISCOVERY_CMDS)
    if disc_count >= 3:
        score += 20
        reasons.append(f"Yoğun keşif ({disc_count} komut) (+20)")
    elif disc_count >= 1:
        score += 10
        reasons.append(f"Keşif komutu ({disc_count} komut) (+10)")

    if "cat /etc/passwd" in commands or "cat /etc/shadow" in commands:
        score += 20
        reasons.append("Kimlik bilgisi çalma girişimi (+20)")

    conn.close()
    score = min(score, 100)

    if score >= 75:
        level = "KRİTİK"
    elif score >= 50:
        level = "YÜKSEK"
    elif score >= 25:
        level = "ORTA"
    else:
        level = "DÜŞÜK"

    return score, level, reasons

def analyze_all():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    
    # Tehdit skoru tablosu oluştur
    cur.execute("""
        CREATE TABLE IF NOT EXISTS threat_scores (
            session_id TEXT PRIMARY KEY,
            score INTEGER,
            level TEXT,
            reasons TEXT
        )
    """)
    conn.commit()

    cur.execute("SELECT session_id, password FROM sessions")
    sessions = cur.fetchall()

    print("\n=== TEHDIT SKORU ANALİZİ ===\n")
    for sid, pwd in sessions:
        cur.execute("SELECT command FROM commands WHERE session_id=? AND command != ''", (sid,))
        cmds = [r[0] for r in cur.fetchall()]
        score, level, reasons = calculate_score(sid, pwd, cmds)
        
        cur.execute("INSERT OR REPLACE INTO threat_scores VALUES (?,?,?,?)",
                    (sid, score, level, "\n".join(reasons)))
        conn.commit()

        cur2 = conn.cursor()
        cur2.execute("SELECT username, src_ip FROM sessions WHERE session_id=?", (sid,))
        info = cur2.fetchone()
        if info:
            print(f"IP: {info[1]} | Kullanıcı: {info[0]} | Parola: {pwd}")
            print(f"Skor: {score}/100 — [{level}]")
            for r in reasons:
                print(f"  → {r}")
            print()

    conn.close()
    print("[✓] Tüm skorlar threat_scores tablosuna kaydedildi")

analyze_all()
