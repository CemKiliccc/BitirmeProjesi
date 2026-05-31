import sqlite3
import numpy as np
from sklearn.ensemble import IsolationForest
import json
import datetime
import threading
import time

DB = "/app/honeypot.db"

WEAK_PASSWORDS = ["123","1234","password","admin","root","test","guest","123456","qwerty"]
DANGEROUS_CMDS = ["wget","curl","nc","ncat","bash","sh","python","perl","chmod","rm"]
DISCOVERY_CMDS = ["ls","pwd","whoami","id","uname","ps","netstat","ifconfig","cat /etc/passwd"]

# Global model
_model = None
_model_lock = threading.Lock()
_last_train = 0
TRAIN_INTERVAL = 60  # Her 60 saniyede bir modeli yeniden eğit

def extract_features(session_id, src_ip, username, password, protocol):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    features = []

    # 1. Zayıf parola
    features.append(1 if password in WEAK_PASSWORDS else 0)
    # 2. Parola uzunluğu
    features.append(min(len(password), 20))
    # 3. Aynı IP'den bağlantı sayısı
    cur.execute("SELECT COUNT(*) FROM sessions WHERE src_ip=?", (src_ip,))
    features.append(min(cur.fetchone()[0], 50))
    # 4. Komut sayısı
    cur.execute("SELECT COUNT(*) FROM commands WHERE session_id=? AND command!=''", (session_id,))
    features.append(min(cur.fetchone()[0], 30))
    # 5. Tehlikeli komut
    cur.execute("SELECT command FROM commands WHERE session_id=?", (session_id,))
    cmds = [r[0] for r in cur.fetchall()]
    features.append(1 if any(c in DANGEROUS_CMDS for c in cmds) else 0)
    # 6. Keşif komutu sayısı
    features.append(sum(1 for c in cmds if c in DISCOVERY_CMDS))
    # 7. Protokol
    proto_map = {"Telnet":0,"SSH":1,"HTTP":2,"FTP":3}
    features.append(proto_map.get(protocol, 0))
    # 8. Saat
    features.append(datetime.datetime.now().hour)
    # 9. Gece saldırısı
    hour = datetime.datetime.now().hour
    features.append(1 if hour < 6 or hour > 22 else 0)
    # 10. Admin kullanıcısı
    features.append(1 if username.lower() in ["admin","root","administrator"] else 0)

    conn.close()
    return features

def train_model():
    global _model, _last_train
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT session_id,src_ip,username,password,protocol FROM sessions")
    sessions = cur.fetchall()
    conn.close()

    if len(sessions) < 5:
        return None

    feature_list = []
    for sid, ip, user, pwd, proto in sessions:
        f = extract_features(sid, ip, user, pwd, proto or "Telnet")
        feature_list.append(f)

    X = np.array(feature_list)
    model = IsolationForest(n_estimators=100, contamination=0.2, random_state=42)
    model.fit(X)
    _last_train = time.time()
    print(f"[ML] Model {len(sessions)} oturum ile egitildi")
    return model

def get_model():
    global _model, _last_train
    with _model_lock:
        if _model is None or (time.time() - _last_train) > TRAIN_INTERVAL:
            _model = train_model()
    return _model

def analyze_session(session_id, src_ip, username, password, protocol):
    """Tek oturum için anlık analiz — honeypot.py'den çağrılır"""
    try:
        model = get_model()
        if model is None:
            return False, 0.0

        features = extract_features(session_id, src_ip, username, password, protocol)
        X = np.array([features])

        prediction = model.predict(X)[0]
        score_raw = model.score_samples(X)[0]
        is_anomaly = prediction == -1
        anomaly_score = max(0, min(100, int((1 - score_raw) * 50)))

        # DB'ye kaydet
        conn = sqlite3.connect(DB)
        cur = conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS ml_results (
            session_id TEXT PRIMARY KEY, timestamp TEXT, src_ip TEXT,
            is_anomaly INTEGER, anomaly_score REAL, features TEXT, prediction TEXT)""")
        cur.execute("INSERT OR REPLACE INTO ml_results VALUES (?,?,?,?,?,?,?)", (
            session_id,
            datetime.datetime.now().isoformat(),
            src_ip,
            int(is_anomaly),
            anomaly_score,
            json.dumps(features),
            "ANOMALİ" if is_anomaly else "NORMAL"
        ))
        conn.commit()
        conn.close()

        status = "⚠ ANOMALİ" if is_anomaly else "✓ NORMAL"
        print(f"  [AI] {src_ip} | {username}/{password} | Skor:{anomaly_score} | {status}")
        return is_anomaly, anomaly_score

    except Exception as e:
        print(f"  [AI ERR] {e}")
        return False, 0.0

def auto_train_loop():
    """Arka planda sürekli model yenile"""
    while True:
        time.sleep(TRAIN_INTERVAL)
        with _model_lock:
            global _model
            _model = train_model()

def start_auto_train():
    """Arka plan eğitim thread'ini başlat"""
    t = threading.Thread(target=auto_train_loop, daemon=True)
    t.start()
    print("[ML] Otomatik eğitim thread'i başlatıldı")

def analyze_all():
    """Tüm oturumları toplu analiz et"""
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS ml_results (
        session_id TEXT PRIMARY KEY, timestamp TEXT, src_ip TEXT,
        is_anomaly INTEGER, anomaly_score REAL, features TEXT, prediction TEXT)""")
    conn.commit()
    conn.close()

    print("\n=== ML ANOMALİ TESPİT ANALİZİ ===\n")
    model = train_model()
    if model is None:
        return

    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT session_id,src_ip,username,password,protocol FROM sessions")
    sessions = cur.fetchall()
    conn.close()

    anomaly_count = 0
    for sid, ip, user, pwd, proto in sessions:
        is_anomaly, score = analyze_session(sid, ip, user, pwd, proto or "Telnet")
        if is_anomaly:
            anomaly_count += 1

    print(f"\n[✓] Toplam: {len(sessions)} oturum")
    print(f"[✓] Anomali: {anomaly_count} ({anomaly_count/len(sessions)*100:.1f}%)")
    print(f"[✓] Normal: {len(sessions)-anomaly_count}")

if __name__ == "__main__":
    analyze_all()
