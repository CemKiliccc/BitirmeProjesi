import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

fig, ax = plt.subplots(1, 1, figsize=(14, 10))
ax.set_xlim(0, 10)
ax.set_ylim(0, 10)
ax.axis('off')

# Renkler
COLOR_NET = '#58a6ff'
COLOR_HONEY = '#e3b341'
COLOR_DB = '#3fb950'
COLOR_DASH = '#f85149'
COLOR_REPORT = '#a371f7'

# Başlık
ax.text(5, 9.5, 'Honeypot CTI Sistem Mimarisi', ha='center', fontsize=18, fontweight='bold')

# 1. Saldırgan (İnternet)
attacker = FancyBboxPatch((0.5, 7), 1.5, 1, boxstyle="round,pad=0.1", 
                          edgecolor=COLOR_NET, facecolor='#0d1117', linewidth=2)
ax.add_patch(attacker)
ax.text(1.25, 7.5, '🌐\nSaldırgan\n(Internet)', ha='center', va='center', fontsize=10, color='white')

# 2. Honeypot Katmanı
honey_telnet = FancyBboxPatch((3, 7.5), 2, 0.7, boxstyle="round,pad=0.05",
                              edgecolor=COLOR_HONEY, facecolor='#2d2108', linewidth=2)
ax.add_patch(honey_telnet)
ax.text(4, 7.85, 'Telnet Honeypot (2323)', ha='center', va='center', fontsize=9, color=COLOR_HONEY)

honey_ssh = FancyBboxPatch((3, 6.5), 2, 0.7, boxstyle="round,pad=0.05",
                           edgecolor=COLOR_HONEY, facecolor='#2d2108', linewidth=2)
ax.add_patch(honey_ssh)
ax.text(4, 6.85, 'SSH Honeypot (2222)', ha='center', va='center', fontsize=9, color=COLOR_HONEY)

# 3. Sahte Shell
shell = FancyBboxPatch((5.5, 6.8), 1.8, 1.2, boxstyle="round,pad=0.05",
                       edgecolor=COLOR_HONEY, facecolor='#2d2108', linewidth=2)
ax.add_patch(shell)
ax.text(6.4, 7.6, 'Sahte Shell', ha='center', fontsize=9, fontweight='bold', color=COLOR_HONEY)
ax.text(6.4, 7.3, 'ls, whoami,\nps, wget, curl', ha='center', fontsize=7, color='white')

# 4. Log Katmanı
log = FancyBboxPatch((0.5, 5), 2, 0.8, boxstyle="round,pad=0.05",
                     edgecolor=COLOR_DB, facecolor='#0d2116', linewidth=2)
ax.add_patch(log)
ax.text(1.5, 5.5, 'Loglama', ha='center', fontsize=9, fontweight='bold', color=COLOR_DB)
ax.text(1.5, 5.2, 'JSONL + SHA-256', ha='center', fontsize=7, color='white')

# 5. Veritabanı
db = FancyBboxPatch((3, 5), 2, 0.8, boxstyle="round,pad=0.05",
                    edgecolor=COLOR_DB, facecolor='#0d2116', linewidth=2)
ax.add_patch(db)
ax.text(4, 5.5, 'SQLite DB', ha='center', fontsize=9, fontweight='bold', color=COLOR_DB)
ax.text(4, 5.2, 'sessions, commands', ha='center', fontsize=7, color='white')

# 6. Analiz Motoru
analysis = FancyBboxPatch((5.5, 5), 2, 0.8, boxstyle="round,pad=0.05",
                         edgecolor=COLOR_DB, facecolor='#0d2116', linewidth=2)
ax.add_patch(analysis)
ax.text(6.5, 5.5, 'Analiz Motoru', ha='center', fontsize=9, fontweight='bold', color=COLOR_DB)
ax.text(6.5, 5.2, 'Pandas + GeoIP2', ha='center', fontsize=7, color='white')

# 7. CTI Katmanı
cti = FancyBboxPatch((0.5, 3.5), 2, 0.8, boxstyle="round,pad=0.05",
                     edgecolor=COLOR_REPORT, facecolor='#2d0d2d', linewidth=2)
ax.add_patch(cti)
ax.text(1.5, 4, 'Tehdit Skoru', ha='center', fontsize=9, fontweight='bold', color=COLOR_REPORT)
ax.text(1.5, 3.7, '0-100 risk puanı', ha='center', fontsize=7, color='white')

mitre = FancyBboxPatch((3, 3.5), 2, 0.8, boxstyle="round,pad=0.05",
                       edgecolor=COLOR_REPORT, facecolor='#2d0d2d', linewidth=2)
ax.add_patch(mitre)
ax.text(4, 4, 'MITRE ATT&CK', ha='center', fontsize=9, fontweight='bold', color=COLOR_REPORT)
ax.text(4, 3.7, 'T1078, T1110, T1082', ha='center', fontsize=7, color='white')

geo = FancyBboxPatch((5.5, 3.5), 2, 0.8, boxstyle="round,pad=0.05",
                     edgecolor=COLOR_REPORT, facecolor='#2d0d2d', linewidth=2)
ax.add_patch(geo)
ax.text(6.5, 4, 'Coğrafi Analiz', ha='center', fontsize=9, fontweight='bold', color=COLOR_REPORT)
ax.text(6.5, 3.7, 'IP → Ülke/Şehir', ha='center', fontsize=7, color='white')

# 8. Çıktı Katmanı
dashboard = FancyBboxPatch((0.5, 1.5), 3, 1, boxstyle="round,pad=0.05",
                          edgecolor=COLOR_DASH, facecolor='#3d1a1a', linewidth=2)
ax.add_patch(dashboard)
ax.text(2, 2.2, 'Web Dashboard', ha='center', fontsize=10, fontweight='bold', color=COLOR_DASH)
ax.text(2, 1.9, 'Flask + WebSocket + Chart.js', ha='center', fontsize=7, color='white')

report = FancyBboxPatch((4, 1.5), 3, 1, boxstyle="round,pad=0.05",
                        edgecolor=COLOR_DASH, facecolor='#3d1a1a', linewidth=2)
ax.add_patch(report)
ax.text(5.5, 2.2, 'PDF Rapor', ha='center', fontsize=10, fontweight='bold', color=COLOR_DASH)
ax.text(5.5, 1.9, 'ReportLab + MITRE Matrix', ha='center', fontsize=7, color='white')

# Oklar
arrow_props = dict(arrowstyle='->', lw=2, color='white', alpha=0.7)

# Saldırgan → Honeypot
ax.annotate('', xy=(3, 7.85), xytext=(2, 7.5), arrowprops=arrow_props)
ax.annotate('', xy=(3, 6.85), xytext=(2, 7.5), arrowprops=arrow_props)

# Honeypot → Shell
ax.annotate('', xy=(5.5, 7.4), xytext=(5, 7.85), arrowprops=arrow_props)
ax.annotate('', xy=(5.5, 7.4), xytext=(5, 6.85), arrowprops=arrow_props)

# Honeypot → Log
ax.annotate('', xy=(1.5, 5.8), xytext=(3, 6.85), arrowprops=arrow_props)

# Log → DB
ax.annotate('', xy=(3, 5.4), xytext=(2.5, 5.4), arrowprops=arrow_props)

# DB → Analiz
ax.annotate('', xy=(5.5, 5.4), xytext=(5, 5.4), arrowprops=arrow_props)

# Analiz → CTI
ax.annotate('', xy=(1.5, 4.3), xytext=(5.5, 5), arrowprops=arrow_props)
ax.annotate('', xy=(4, 4.3), xytext=(6, 5), arrowprops=arrow_props)
ax.annotate('', xy=(6.5, 4.3), xytext=(6.5, 5), arrowprops=arrow_props)

# CTI → Dashboard
ax.annotate('', xy=(2, 2.5), xytext=(2, 3.5), arrowprops=arrow_props)

# CTI → Report
ax.annotate('', xy=(5.5, 2.5), xytext=(5, 3.5), arrowprops=arrow_props)

# Alt not
ax.text(5, 0.5, '© 2026 Honeypot CTI System - İstanbul Atlas Üniversitesi', 
        ha='center', fontsize=8, style='italic', color='gray')

plt.tight_layout()
plt.savefig('system_architecture.png', dpi=300, bbox_inches='tight', facecolor='#0d1117')
print("[✓] Mimari diyagram kaydedildi: system_architecture.png")
plt.close()
