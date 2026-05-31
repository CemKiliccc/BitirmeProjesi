import pandas as pd
import sqlite3
import json

# JSONL dosyasını yükle
df = pd.read_json("sessions.jsonl", lines=True)
df["timestamp"] = pd.to_datetime(df["timestamp"])
df["hour"] = df["timestamp"].dt.hour

print("=== TOPLAM OTURUM ===")
print(len(df))

print("\n=== EN SIK KULLANICI ADLARI ===")
print(df["username"].value_counts().head(10))

print("\n=== EN SIK PAROLALAR ===")
print(df["password"].value_counts().head(10))

print("\n=== SAATLİK YOĞUNLUK ===")
print(df.groupby("hour").size())

# SQLite'a aktar
conn = sqlite3.connect("honeypot.db")
df.to_sql("sessions", conn, if_exists="replace", index=False)
conn.close()
print("\n[✓] Veriler honeypot.db'ye aktarıldı")
