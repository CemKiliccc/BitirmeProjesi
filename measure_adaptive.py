import socket
import time
import statistics
import json
import datetime

DB = "/home/vboxuser/honeypot/honeypot.db"

def connect_and_measure(user, pwd, commands, label):
    """Bağlantı süresini ölç"""
    start = time.time()
    cmd_count = 0
    try:
        s = socket.socket()
        s.settimeout(10)
        s.connect(('127.0.0.1', 2323))

        # Login
        s.recv(2048)
        s.send((user + '\r\n').encode())
        s.recv(2048)
        s.send((pwd + '\r\n').encode())
        s.recv(2048)  # Login incorrect + shell prompt

        # Komutları gönder
        for cmd in commands:
            s.recv(2048)  # prompt bekle
            s.send((cmd + '\r\n').encode())
            time.sleep(0.3)
            cmd_count += 1

        s.send(b'exit\r\n')
        s.recv(2048)
        s.close()
    except: pass

    duration = time.time() - start
    return duration, cmd_count

print("=" * 60)
print("   ADAPTİF HONEYPOT — SÜRE ÖLÇÜM TESTİ")
print("=" * 60)
print()

results = {}

# SENARYO 1: Normal kullanıcı (adaptasyon yok)
print("[1] Normal kullanici senaryosu (adaptasyon yok)...")
normal_times = []
for i in range(5):
    duration, cmds = connect_and_measure(
        f"user{i}", f"pass{i}",
        ["ls", "pwd", "whoami"],
        "normal"
    )
    normal_times.append(duration)
    print(f"    Deneme {i+1}: {duration:.2f}s ({cmds} komut)")
    time.sleep(0.5)

results["normal"] = {
    "ortalama": statistics.mean(normal_times),
    "min": min(normal_times),
    "max": max(normal_times),
    "komut": 3
}
print(f"    Ortalama: {results['normal']['ortalama']:.2f}s\n")

# SENARYO 2: Keşif yapan saldırgan (rich_environment)
print("[2] Kesif senaryosu (rich_environment adaptasyonu)...")
recon_times = []
for i in range(5):
    duration, cmds = connect_and_measure(
        f"recon{i}", f"pass{i}",
        ["ls", "whoami", "id", "uname", "ps", "netstat", "ifconfig", "df -h"],
        "recon"
    )
    recon_times.append(duration)
    print(f"    Deneme {i+1}: {duration:.2f}s ({cmds} komut)")
    time.sleep(0.5)

results["recon"] = {
    "ortalama": statistics.mean(recon_times),
    "min": min(recon_times),
    "max": max(recon_times),
    "komut": 8
}
print(f"    Ortalama: {results['recon']['ortalama']:.2f}s\n")

# SENARYO 3: İndirme deneyen saldırgan (fake_download)
print("[3] Indirme senaryosu (fake_download adaptasyonu)...")
download_times = []
for i in range(5):
    duration, cmds = connect_and_measure(
        f"hacker{i}", f"pass{i}",
        ["ls", "whoami", "wget", "curl"],
        "download"
    )
    download_times.append(duration)
    print(f"    Deneme {i+1}: {duration:.2f}s ({cmds} komut)")
    time.sleep(0.5)

results["download"] = {
    "ortalama": statistics.mean(download_times),
    "min": min(download_times),
    "max": max(download_times),
    "komut": 4
}
print(f"    Ortalama: {results['download']['ortalama']:.2f}s\n")

# SENARYO 4: Kimlik bilgisi çalan saldırgan (fake_credentials)
print("[4] Kimlik bilgisi calma senaryosu (fake_credentials)...")
cred_times = []
for i in range(5):
    duration, cmds = connect_and_measure(
        f"stealer{i}", f"pass{i}",
        ["ls", "whoami", "cat /etc/passwd", "cat /etc/shadow"],
        "cred"
    )
    cred_times.append(duration)
    print(f"    Deneme {i+1}: {duration:.2f}s ({cmds} komut)")
    time.sleep(0.5)

results["cred"] = {
    "ortalama": statistics.mean(cred_times),
    "min": min(cred_times),
    "max": max(cred_times),
    "komut": 4
}
print(f"    Ortalama: {results['cred']['ortalama']:.2f}s\n")

# SONUÇLAR
print("=" * 60)
print("   ÖLÇÜM SONUÇLARI")
print("=" * 60)
print(f"{'Senaryo':<25} {'Ort. Süre':>10} {'Min':>8} {'Max':>8} {'Komut':>7}")
print("-" * 60)

labels = {
    "normal": "Normal Kullanici",
    "recon": "Kesif (rich_env)",
    "download": "Indirme (fake_dl)",
    "cred": "Kimlik Calma"
}

for key, label in labels.items():
    r = results[key]
    print(f"{label:<25} {r['ortalama']:>9.2f}s {r['min']:>7.2f}s {r['max']:>7.2f}s {r['komut']:>7}")

print("-" * 60)

# En uzun tutulan senaryo
max_scenario = max(results.items(), key=lambda x: x[1]['ortalama'])
normal_avg = results['normal']['ortalama']
max_avg = max_scenario[1]['ortalama']
artis = ((max_avg - normal_avg) / normal_avg) * 100 if normal_avg > 0 else 0

print(f"\nEn uzun tutulan: {labels[max_scenario[0]]} ({max_avg:.2f}s)")
print(f"Normal'e gore artis: %{artis:.1f}")
print(f"\nSonuc: Adaptif honeypot saldırgani normal'e gore")
print(f"       ortalama %{artis:.1f} daha uzun sistemde tutuyor!")

# Kaydet
with open('/home/vboxuser/honeypot/adaptive_measurement.json', 'w') as f:
    json.dump({
        "timestamp": datetime.datetime.now().isoformat(),
        "results": results,
        "conclusion": f"Adaptif honeypot saldırgani %{artis:.1f} daha uzun tutuyor"
    }, f, indent=2, ensure_ascii=False)

print("\n[✓] Sonuclar adaptive_measurement.json dosyasına kaydedildi")
