import pandas as pd
import matplotlib.pyplot as plt
import sqlite3

conn = sqlite3.connect("honeypot.db")
df = pd.read_sql("SELECT * FROM sessions", conn)
conn.close()

fig, axes = plt.subplots(2, 2, figsize=(12, 8))
fig.suptitle("Honeypot CTI Dashboard", fontsize=16, fontweight="bold")

# 1. En sık kullanıcı adları
df["username"].value_counts().head(10).plot(
    kind="barh", ax=axes[0,0], color="steelblue")
axes[0,0].set_title("En Sık Kullanıcı Adları")
axes[0,0].set_xlabel("Deneme Sayısı")

# 2. En sık parolalar
df["password"].value_counts().head(10).plot(
    kind="barh", ax=axes[0,1], color="coral")
axes[0,1].set_title("En Sık Parolalar")
axes[0,1].set_xlabel("Deneme Sayısı")

# 3. Saatlik yoğunluk
df["timestamp"] = pd.to_datetime(df["timestamp"])
df["hour"] = df["timestamp"].dt.hour
df.groupby("hour").size().plot(
    kind="bar", ax=axes[1,0], color="green")
axes[1,0].set_title("Saatlik Saldırı Yoğunluğu")
axes[1,0].set_xlabel("Saat")
axes[1,0].set_ylabel("Bağlantı Sayısı")

# 4. MITRE ATT&CK taktik dağılımı
WEAK = ["123", "1234", "password", "admin", "root", "test"]
taktikler = {
    "Initial Access": len(df),
    "Credential Access": len(df),
    "Weak Password": len(df[df["password"].isin(WEAK)])
}
pd.Series(taktikler).plot(
    kind="bar", ax=axes[1,1], color="purple")
axes[1,1].set_title("MITRE ATT&CK Taktik Dağılımı")
axes[1,1].set_ylabel("Oturum Sayısı")
axes[1,1].tick_params(axis="x", rotation=15)

plt.tight_layout()
plt.savefig("cti_dashboard.png", dpi=150)
print("[✓] Dashboard kaydedildi: cti_dashboard.png")
plt.show()
