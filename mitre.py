import sqlite3
import pandas as pd

conn = sqlite3.connect("honeypot.db")
df = pd.read_sql("SELECT * FROM sessions", conn)
conn.close()

WEAK_PASSWORDS = ["123", "1234", "password", "admin", "root", "test"]

def classify(row):
    tactics = ["Initial Access (T1078)", "Credential Access (T1110)"]
    if row["password"] in WEAK_PASSWORDS:
        tactics.append("Credential Access - Weak Password (T1110.001)")
    if row["username"] in ["root", "admin", "test", "guest"]:
        tactics.append("Valid Accounts - Default (T1078.001)")
    return tactics

print("=== MITRE ATT&CK EŞLEŞTİRMESİ ===\n")
for _, row in df.iterrows():
    print(f"IP: {row['src_ip']} | user: {row['username']} | pass: {row['password']}")
    for tactic in classify(row):
        print(f"  → {tactic}")
    print()

# Özet
print("=== TAKTİK DAĞILIMI ===")
print("Initial Access     : her oturum")
print("Credential Access  : her oturum")
weak = df[df["password"].isin(WEAK_PASSWORDS)]
print(f"Zayıf Parola       : {len(weak)}/{len(df)} oturum")
