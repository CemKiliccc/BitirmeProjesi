import json
import sqlite3
import requests
import time

def get_geo(ip):
    if ip.startswith("127.") or ip.startswith("192.") or ip.startswith("10."):
        return {"country": "Local", "city": "Local", "lat": 0, "lon": 0, "isp": "Local"}
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        d = r.json()
        if d["status"] == "success":
            return {
                "country": d.get("country", "Unknown"),
                "city": d.get("city", "Unknown"),
                "lat": d.get("lat", 0),
                "lon": d.get("lon", 0),
                "isp": d.get("isp", "Unknown")
            }
    except:
        pass
    return {"country": "Unknown", "city": "Unknown", "lat": 0, "lon": 0, "isp": "Unknown"}

# JSONL'den oku
sessions = []
with open("sessions.jsonl") as f:
    for line in f:
        sessions.append(json.loads(line))

# Her session'a geo ekle
enriched = []
seen_ips = {}

for s in sessions:
    ip = s["src_ip"]
    if ip not in seen_ips:
        geo = get_geo(ip)
        seen_ips[ip] = geo
        time.sleep(0.5)  # Rate limit: dakikada 45 istek
    s.update(seen_ips[ip])
    enriched.append(s)
    print(f"[+] {ip} → {seen_ips[ip]['country']} / {seen_ips[ip]['city']}")

# SQLite'a kaydet
conn = sqlite3.connect("honeypot.db")
cur = conn.cursor()
cur.execute("""
    CREATE TABLE IF NOT EXISTS sessions_geo (
        session_id TEXT,
        timestamp TEXT,
        src_ip TEXT,
        username TEXT,
        password TEXT,
        country TEXT,
        city TEXT,
        lat REAL,
        lon REAL,
        isp TEXT
    )
""")
for s in enriched:
    cur.execute("""
        INSERT OR REPLACE INTO sessions_geo VALUES (?,?,?,?,?,?,?,?,?,?)
    """, (
        s.get("session_id",""), s.get("timestamp",""),
        s.get("src_ip",""), s.get("username",""), s.get("password",""),
        s.get("country",""), s.get("city",""),
        s.get("lat",0), s.get("lon",0), s.get("isp","")
    ))
conn.commit()
conn.close()
print("\n[✓] Veriler sessions_geo tablosuna kaydedildi")
