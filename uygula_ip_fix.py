import sys, shutil

DB_FONKSIYONLAR = """
import threading as _threading
_db_lock = threading.Lock()

def init_blocked_ips_table():
    with _db_lock:
        conn = sqlite3.connect(DB_PATH)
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
        conn = sqlite3.connect(DB_PATH)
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
        conn = sqlite3.connect(DB_PATH)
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
        conn = sqlite3.connect(DB_PATH)
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
        conn.commit()
        conn.close()

def get_remaining_block_time(ip):
    with _db_lock:
        conn = sqlite3.connect(DB_PATH)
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
        conn = sqlite3.connect(DB_PATH)
        cur = conn.execute("DELETE FROM blocked_ips WHERE blocked_until < datetime('now')")
        deleted = cur.rowcount
        conn.commit()
        conn.close()
    if deleted:
        print(f"[+] {deleted} adet suresi gecmis IP engeli temizlendi")

init_blocked_ips_table()
cleanup_expired_blocks()
"""

path = 'honeypot.py'
with open(path, 'r') as f:
    content = f.read()

shutil.copy(path, path + '.yedek')
print(f"[OK] Yedek olusturuldu: {path}.yedek")

if 'blocked_ips = {}' in content:
    content = content.replace(
        'blocked_ips = {}',
        '# blocked_ips artik SQLite\'da\n' + DB_FONKSIYONLAR
    )
    print("[OK] DB fonksiyonlari eklendi")

replacements = [
    ('blocked_ips[ip] = end_time', 'block_ip(ip, duration_seconds=300)'),
    ('del blocked_ips[ip]', 'unblock_ip(ip)'),
    ('return int((blocked_ips[ip] - datetime.datetime.now()).total_seconds())', 'return get_remaining_block_time(ip)'),
]

for old, new in replacements:
    if old in content:
        content = content.replace(old, new, 1)
        print(f"[OK] Degistirildi: {old[:45]}")
    else:
        print(f"[UYARI] Bulunamadi: {old[:45]}")

# if ip in blocked_ips → is_ip_blocked(ip)
content = content.replace('if ip in blocked_ips:', 'if is_ip_blocked(ip):')
print("[OK] blocked_ips kontrolleri guncellendi")

with open(path, 'w') as f:
    f.write(content)
print("[OK] honeypot.py basariyla guncellendi!")
