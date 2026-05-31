import socket
import time
import datetime

print("=" * 60)
print("   BRUTE-FORCE ENGEL — FALSE POSITIVE TESTİ")
print("=" * 60)

def connect(user, pwd, timeout=5):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect(('127.0.0.1', 2323))
        s.recv(2048)
        s.send((user + '\r\n').encode())
        s.recv(2048)
        s.send((pwd + '\r\n').encode())
        resp = s.recv(2048).decode(errors='ignore')
        s.close()
        if 'Too many' in resp or 'refused' in resp.lower():
            return "ENGEL"
        elif 'incorrect' in resp.lower() or 'Welcome' in resp:
            return "OK"
        return "OK"
    except Exception as e:
        return f"ERR:{e}"

results = {
    "true_positive": 0,   # Gerçek saldırgan engellendi
    "false_positive": 0,  # Normal kullanıcı engellendi
    "true_negative": 0,   # Normal kullanıcı geçti
    "false_negative": 0,  # Saldırgan geçti
}

# DB'yi sıfırla
import sqlite3
conn = sqlite3.connect('/home/vboxuser/honeypot/honeypot.db')
cur = conn.cursor()
cur.execute("UPDATE sessions SET timestamp = datetime('now', '-10 minutes')")
conn.commit()
conn.close()
time.sleep(1)

print("\n[TEST 1] Normal kullanici — az baglanti (False Positive kontrolu)")
print("-" * 50)
for i in range(3):
    result = connect(f"normaluser{i}", f"mypass{i}")
    label = "✓ NORMAL (dogru)" if result == "OK" else "✗ YANLIS ENGEL (false positive)"
    print(f"  Baglanti {i+1}: {result} — {label}")
    if result == "OK":
        results["true_negative"] += 1
    else:
        results["false_positive"] += 1
    time.sleep(0.5)

# DB sıfırla
conn = sqlite3.connect('/home/vboxuser/honeypot/honeypot.db')
cur = conn.cursor()
cur.execute("UPDATE sessions SET timestamp = datetime('now', '-10 minutes')")
conn.commit()
conn.close()
time.sleep(1)

print("\n[TEST 2] Brute-force saldirgan — cok baglanti (True Positive kontrolu)")
print("-" * 50)
for i in range(12):
    result = connect("admin", f"attempt{i}")
    if result == "ENGEL":
        results["true_positive"] += 1
        print(f"  Baglanti {i+1}: {result} — ✓ ENGEL DOGRU (true positive)")
    elif result == "OK":
        results["false_negative"] += 1
        print(f"  Baglanti {i+1}: {result} — geciyor")
    else:
        print(f"  Baglanti {i+1}: {result}")
    time.sleep(0.2)

# DB sıfırla
conn = sqlite3.connect('/home/vboxuser/honeypot/honeypot.db')
cur = conn.cursor()
cur.execute("UPDATE sessions SET timestamp = datetime('now', '-10 minutes')")
conn.commit()
conn.close()
time.sleep(1)

print("\n[TEST 3] Karisik trafik — normal + saldirgan")
print("-" * 50)
normal_users = [("alice", "mypass123"), ("bob", "securepass"), ("charlie", "password99")]
attack_users = [("admin", f"brute{i}") for i in range(15)]

for i, (user, pwd) in enumerate(normal_users):
    result = connect(user, pwd)
    label = "✓ DOGRU" if result == "OK" else "✗ FALSE POSITIVE"
    print(f"  Normal [{user}]: {result} — {label}")
    if result == "OK":
        results["true_negative"] += 1
    else:
        results["false_positive"] += 1
    time.sleep(0.3)

for i, (user, pwd) in enumerate(attack_users):
    result = connect(user, pwd)
    if result == "ENGEL":
        results["true_positive"] += 1
        print(f"  Saldiri [{user}/{pwd}]: ENGEL — ✓ TRUE POSITIVE")
        break
    else:
        results["false_negative"] += 1
        print(f"  Saldiri [{user}/{pwd}]: gecti")
    time.sleep(0.2)

# SONUÇLAR
print("\n" + "=" * 60)
print("   SONUÇLAR")
print("=" * 60)
print(f"  True Positive  (Saldirgan engellendi) : {results['true_positive']}")
print(f"  True Negative  (Normal kullanici gecti): {results['true_negative']}")
print(f"  False Positive (Normal kullanici engel): {results['false_positive']}")
print(f"  False Negative (Saldirgan gecti)       : {results['false_negative']}")

total = sum(results.values())
if total > 0:
    accuracy = (results['true_positive'] + results['true_negative']) / total * 100
    fp_rate = results['false_positive'] / max(results['true_negative'] + results['false_positive'], 1) * 100
    print(f"\n  Dogruluk Orani : %{accuracy:.1f}")
    print(f"  False Positive : %{fp_rate:.1f}")
    print(f"\n  Sonuc: Sistem %{accuracy:.1f} dogrulukla calisıyor")
    print(f"         False positive orani: %{fp_rate:.1f}")

import json
with open('/home/vboxuser/honeypot/bruteforce_measurement.json', 'w') as f:
    json.dump({
        "timestamp": datetime.datetime.now().isoformat(),
        "results": results,
        "accuracy": accuracy if total > 0 else 0,
        "false_positive_rate": fp_rate if total > 0 else 0
    }, f, indent=2)

print("\n[✓] Sonuclar bruteforce_measurement.json dosyasına kaydedildi")
