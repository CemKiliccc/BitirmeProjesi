import sqlite3
import folium
from folium.plugins import HeatMap, MarkerCluster
import json
from datetime import datetime

DB = "/home/vboxuser/honeypot/honeypot.db"

# Demo saldırı verileri — gerçek internet trafiği gelince bunlar değişir
DEMO_ATTACKS = [
    {"ip": "185.220.101.45", "country": "Almanya", "city": "Frankfurt", "lat": 50.11, "lon": 8.68, "cnt": 15, "type": "Telnet"},
    {"ip": "45.142.212.100", "country": "Rusya", "city": "Moskova", "lat": 55.75, "lon": 37.61, "cnt": 23, "type": "SSH"},
    {"ip": "103.75.190.12", "country": "Cin", "city": "Pekin", "lat": 39.90, "lon": 116.39, "cnt": 45, "type": "HTTP"},
    {"ip": "194.165.16.75", "country": "Hollanda", "city": "Amsterdam", "lat": 52.37, "lon": 4.89, "cnt": 8, "type": "FTP"},
    {"ip": "91.240.118.172", "country": "Ukrayna", "city": "Kiev", "lat": 50.45, "lon": 30.52, "cnt": 12, "type": "SSH"},
    {"ip": "5.188.206.14", "country": "Rusya", "city": "St.Petersburg", "lat": 59.93, "lon": 30.32, "cnt": 19, "type": "Telnet"},
    {"ip": "89.248.165.36", "country": "Hollanda", "city": "Rotterdam", "lat": 51.92, "lon": 4.47, "cnt": 7, "type": "HTTP"},
    {"ip": "62.210.183.50", "country": "Fransa", "city": "Paris", "lat": 48.85, "lon": 2.35, "cnt": 11, "type": "SSH"},
    {"ip": "218.92.0.218", "country": "Cin", "city": "Sangay", "lat": 31.22, "lon": 121.46, "cnt": 33, "type": "FTP"},
    {"ip": "185.156.73.54", "country": "Romanya", "city": "Bukres", "lat": 44.43, "lon": 26.10, "cnt": 9, "type": "Telnet"},
    {"ip": "41.216.186.30", "country": "Nijerya", "city": "Lagos", "lat": 6.52, "lon": 3.38, "cnt": 6, "type": "HTTP"},
    {"ip": "180.101.88.197", "country": "Cin", "city": "Nanjing", "lat": 32.06, "lon": 118.78, "cnt": 28, "type": "SSH"},
    {"ip": "192.241.209.188", "country": "ABD", "city": "New York", "lat": 40.71, "lon": -74.00, "cnt": 5, "type": "HTTP"},
    {"ip": "159.65.74.168", "country": "Singapur", "city": "Singapur", "lat": 1.35, "lon": 103.82, "cnt": 14, "type": "SSH"},
    {"ip": "185.220.100.253", "country": "Almanya", "city": "Berlin", "lat": 52.52, "lon": 13.40, "cnt": 21, "type": "Telnet"},
    {"ip": "80.82.77.139", "country": "Hollanda", "city": "Amsterdam", "lat": 52.38, "lon": 4.90, "cnt": 17, "type": "FTP"},
    {"ip": "58.218.199.234", "country": "Cin", "city": "Hangzhou", "lat": 30.27, "lon": 120.15, "cnt": 39, "type": "SSH"},
    {"ip": "185.234.219.100", "country": "Italya", "city": "Milano", "lat": 45.46, "lon": 9.19, "cnt": 8, "type": "HTTP"},
    {"ip": "77.73.68.100", "country": "Turkiye", "city": "Istanbul", "lat": 41.01, "lon": 28.97, "cnt": 4, "type": "Telnet"},
    {"ip": "196.207.44.175", "country": "Kenya", "city": "Nairobi", "lat": -1.29, "lon": 36.82, "cnt": 3, "type": "SSH"},
]

# Renk haritası
COLORS = {
    "Telnet": "orange",
    "SSH": "blue",
    "HTTP": "purple",
    "FTP": "green",
}

THREAT_COLORS = {
    "low": "green",
    "medium": "orange",
    "high": "red",
}

def get_threat_level(cnt):
    if cnt >= 30: return "high"
    if cnt >= 10: return "medium"
    return "low"

def generate_map():
    # Merkez harita
    m = folium.Map(
        location=[30, 20],
        zoom_start=2,
        tiles="CartoDB dark_matter"
    )

    # DB'den gerçek veriler
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    real_attacks = []
    try:
        cur.execute("""
            SELECT src_ip, country, city, lat, lon, COUNT(*) as cnt
            FROM sessions_geo
            WHERE lat != 0 AND lon != 0
            GROUP BY src_ip
        """)
        for r in cur.fetchall():
            real_attacks.append({
                "ip": r[0], "country": r[1], "city": r[2],
                "lat": r[3], "lon": r[4], "cnt": r[5], "type": "Real"
            })
    except: pass

    # Protokol istatistikleri
    stats = {"Telnet": 0, "SSH": 0, "HTTP": 0, "FTP": 0}
    try:
        cur.execute("SELECT protocol, COUNT(*) FROM sessions GROUP BY protocol")
        for proto, cnt in cur.fetchall():
            if proto in stats:
                stats[proto] = cnt
    except: pass
    conn.close()

    # Gerçek veri varsa kullan, yoksa demo
    attacks = real_attacks if real_attacks else DEMO_ATTACKS
    is_demo = len(real_attacks) == 0

    # Marker cluster
    marker_cluster = MarkerCluster(name="Saldırılar").add_to(m)

    # HeatMap verisi
    heat_data = []

    for attack in attacks:
        lat, lon = attack["lat"], attack["lon"]
        cnt = attack["cnt"]
        threat = get_threat_level(cnt)
        color = THREAT_COLORS[threat]
        proto = attack.get("type", "Unknown")
        proto_color = COLORS.get(proto, "gray")

        # HeatMap için
        heat_data.append([lat, lon, cnt])

        # Marker
        icon = folium.Icon(
            color=color,
            icon="exclamation-sign",
            prefix="glyphicon"
        )

        popup_html = f"""
        <div style='background:#1a1a2e;color:#c9d1d9;padding:12px;border-radius:8px;font-family:monospace;min-width:200px'>
            <h4 style='color:#f85149;margin:0 0 8px 0'>⚠ Saldırı Kaynağı</h4>
            <table style='width:100%'>
                <tr><td style='color:#8b949e'>IP:</td><td style='color:#58a6ff;font-weight:bold'>{attack['ip']}</td></tr>
                <tr><td style='color:#8b949e'>Ülke:</td><td>{attack['country']}</td></tr>
                <tr><td style='color:#8b949e'>Şehir:</td><td>{attack['city']}</td></tr>
                <tr><td style='color:#8b949e'>Protokol:</td><td style='color:{proto_color}'>{proto}</td></tr>
                <tr><td style='color:#8b949e'>Bağlantı:</td><td style='color:#f85149;font-weight:bold'>{cnt}</td></tr>
                <tr><td style='color:#8b949e'>Tehdit:</td><td style='color:{"#f85149" if threat=="high" else "#e3b341" if threat=="medium" else "#3fb950"}'>{threat.upper()}</td></tr>
            </table>
            {"<p style='color:#e3b341;font-size:10px;margin-top:8px'>⚠ Demo veri — gerçek trafik için VPS gerekli</p>" if is_demo else ""}
        </div>
        """

        folium.Marker(
            location=[lat, lon],
            popup=folium.Popup(popup_html, max_width=250),
            tooltip=f"{attack['ip']} ({attack['country']}) — {cnt} bağlantı",
            icon=icon
        ).add_to(marker_cluster)

        # Büyük saldırılar için daire
        if cnt >= 20:
            folium.Circle(
                location=[lat, lon],
                radius=cnt * 8000,
                color=color,
                fill=True,
                fill_opacity=0.15,
                weight=2,
            ).add_to(m)

    # HeatMap katmanı
    HeatMap(
        heat_data,
        name="Yoğunluk Haritası",
        min_opacity=0.3,
        radius=25,
        blur=15,
    ).add_to(m)

    # Katman kontrolü
    folium.LayerControl().add_to(m)

    # Bilgi kutusu
    demo_note = "<br><span style='color:#e3b341'>⚠ Demo veri kullanılıyor</span>" if is_demo else ""
    total_attacks = sum(a['cnt'] for a in attacks)

    legend_html = f"""
    <div style='position:fixed;bottom:30px;left:30px;z-index:1000;
                background:#0d1117;border:2px solid #30363d;border-radius:10px;
                padding:15px;font-family:monospace;color:#c9d1d9;min-width:220px'>
        <h4 style='color:#58a6ff;margin:0 0 10px 0'>&#9632; Honeypot CTI</h4>
        <div style='margin-bottom:5px'><span style='color:#f85149'>&#9679;</span> Yüksek Tehdit (&gt;=30)</div>
        <div style='margin-bottom:5px'><span style='color:#e3b341'>&#9679;</span> Orta Tehdit (10-29)</div>
        <div style='margin-bottom:5px'><span style='color:#3fb950'>&#9679;</span> Düşük Tehdit (&lt;10)</div>
        <hr style='border-color:#30363d;margin:10px 0'>
        <div>Toplam Saldırı: <b style='color:#f85149'>{total_attacks}</b></div>
        <div>Kaynak Sayısı: <b style='color:#58a6ff'>{len(attacks)}</b></div>
        <div>Telnet: <b style='color:#e3b341'>{stats['Telnet']}</b></div>
        <div>SSH: <b style='color:#388bfd'>{stats['SSH']}</b></div>
        <div>HTTP: <b style='color:#a371f7'>{stats['HTTP']}</b></div>
        <div>FTP: <b style='color:#39d353'>{stats['FTP']}</b></div>
        {demo_note}
        <hr style='border-color:#30363d;margin:10px 0'>
        <div style='font-size:10px;color:#8b949e'>
            Cem KILIÇ — 220401044<br>
            İstanbul Atlas Üniversitesi
        </div>
    </div>
    """
    m.get_root().html.add_child(folium.Element(legend_html))

    # Başlık
    title_html = """
    <div style='position:fixed;top:10px;left:50%;transform:translateX(-50%);z-index:1000;
                background:#0d1117;border:2px solid #58a6ff;border-radius:10px;
                padding:10px 20px;font-family:monospace;color:#58a6ff;font-weight:bold;font-size:16px'>
        &#9632; Honeypot CTI — Küresel Saldırı Haritası
    </div>
    """
    m.get_root().html.add_child(folium.Element(title_html))

    m.save("attack_map.html")
    print(f"[✓] Harita kaydedildi: attack_map.html")
    print(f"[*] {len(attacks)} saldırı kaynağı gösteriliyor")
    if is_demo:
        print("[!] Demo veri kullanılıyor — gerçek trafik için VPS kurulumu gerekli")

if __name__ == "__main__":
    generate_map()
