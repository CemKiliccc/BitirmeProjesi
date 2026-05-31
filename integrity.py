import hashlib
import datetime

def hash_logfile(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    digest = sha256.hexdigest()
    timestamp = datetime.datetime.utcnow().isoformat()
    with open("log_manifest.txt", "a") as mf:
        mf.write(f"{timestamp} | {filepath} | {digest}\n")
    print(f"[✓] Hash alındı: {digest}")
    return digest

hash_logfile("sessions.jsonl")
