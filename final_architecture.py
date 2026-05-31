from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import matplotlib.patches as mpatches

# Font ayarları - Türkçe karakter desteği
plt.rcParams['font.sans-serif'] = ['DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

# 1. AKIŞ DİYAGRAMI
fig, ax = plt.subplots(figsize=(14, 10))
ax.set_xlim(0, 14)
ax.set_ylim(0, 12)
ax.axis('off')
fig.patch.set_facecolor('white')

# Renkler
C1 = '#2E86AB'
C2 = '#A23B72'
C3 = '#F18F01'
C4 = '#C73E1D'
C5 = '#6A994E'

def draw_layer(x, y, w, h, title, desc, color, num):
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.15",
                         edgecolor=color, facecolor=color, linewidth=3, alpha=0.9)
    ax.add_patch(box)
    ax.text(x+0.3, y+h-0.3, f"LAYER {num}", fontsize=10, 
            fontweight='bold', color='white', alpha=0.95)
    ax.text(x+w/2, y+h/2+0.15, title, ha='center', va='center', fontsize=12, 
            fontweight='bold', color='white')
    ax.text(x+w/2, y+h/2-0.35, desc, ha='center', va='center', fontsize=9, 
            color='white', alpha=0.9)

# Katmanlar - yeniden konumlandırılmış
draw_layer(1, 10, 12, 1.2, "Internet Traffic", "Port 2323 (Telnet) | Port 2222 (SSH)", C1, 1)
draw_layer(1, 8.2, 5.5, 1.4, "Honeypot Engine", "Socket Server + Protocol Emulation", C2, 2)
draw_layer(7.5, 8.2, 5.5, 1.4, "Fake Shell", "20+ Commands Interactive Session", C2, 2)
draw_layer(1, 6.2, 3.5, 1.4, "Logging", "JSONL + SHA256", C3, 3)
draw_layer(5, 6.2, 3.5, 1.4, "Database", "SQLite3", C3, 3)
draw_layer(9, 6.2, 4, 1.4, "Analysis", "Pandas + Patterns", C3, 3)
draw_layer(1, 4, 2.5, 1.6, "Threat Score", "0-100 Risk Calc", C4, 4)
draw_layer(4, 4, 2.8, 1.6, "MITRE ATT&CK", "Tactic Mapping", C4, 4)
draw_layer(7.3, 4, 2.8, 1.6, "GeoIP", "Country/City", C4, 4)
draw_layer(10.5, 4, 2.5, 1.6, "Patterns", "Command Freq", C4, 4)
draw_layer(1, 1.8, 6, 1.8, "Web Dashboard", "Flask + WebSocket + Chart.js", C5, 5)
draw_layer(7.5, 1.8, 5.5, 1.8, "PDF Report", "ReportLab + MITRE Matrix", C5, 5)

# Oklar - düzeltilmiş koordinatlar
def draw_arrow(x1, y1, x2, y2):
    arrow = FancyArrowPatch((x1, y1), (x2, y2),
                           arrowstyle='->', mutation_scale=25, 
                           linewidth=2.5, color='#333', alpha=0.7)
    ax.add_patch(arrow)

# Layer 1 -> Layer 2
draw_arrow(3.5, 10, 3.5, 9.6)
draw_arrow(10, 10, 10, 9.6)

# Layer 2 -> Layer 3
draw_arrow(3, 8.2, 2.5, 7.6)
draw_arrow(6.5, 8.2, 6.5, 7.6)
draw_arrow(10.5, 8.2, 11, 7.6)

# Layer 3 -> Layer 4
draw_arrow(2.5, 6.2, 2.2, 5.6)
draw_arrow(5.5, 6.2, 5.4, 5.6)
draw_arrow(8.5, 6.2, 8.7, 5.6)
draw_arrow(11, 6.2, 11.7, 5.6)

# Layer 4 -> Layer 5
draw_arrow(2.5, 4, 4, 3.6)
draw_arrow(5.5, 4, 6, 3.6)
draw_arrow(8.7, 4, 10, 3.6)
draw_arrow(11, 4, 10.5, 3.6)

# Başlık
title_box = mpatches.FancyBboxPatch((2, 11.3), 10, 0.6, 
                                    boxstyle="round,pad=0.1", 
                                    facecolor='#1a1a2e', edgecolor='#1a1a2e')
ax.add_patch(title_box)
ax.text(7, 11.6, 'HONEYPOT CTI SYSTEM ARCHITECTURE', ha='center', fontsize=16, 
        fontweight='bold', color='white')

plt.tight_layout()
plt.savefig('/tmp/arch_flow.png', dpi=300, bbox_inches='tight', facecolor='white')
plt.close()

# 2. İSTATİSTİKLER
fig, axes = plt.subplots(2, 2, figsize=(13, 9))
fig.patch.set_facecolor('white')

# Grafik 1
protocols = ['Telnet', 'SSH']
counts = [12, 5]
bars = axes[0,0].bar(protocols, counts, color=['#2E86AB', '#A23B72'], 
                     edgecolor='black', linewidth=2)
axes[0,0].set_title('Protokol Dagilimi', fontsize=13, fontweight='bold', pad=10)
axes[0,0].set_ylabel('Baglanti Sayisi', fontsize=11)
axes[0,0].grid(axis='y', alpha=0.3, linestyle='--')
for i, v in enumerate(counts):
    axes[0,0].text(i, v+0.3, str(v), ha='center', fontweight='bold', fontsize=11)

# Grafik 2
tactics = ['Initial\nAccess', 'Credential\nAccess', 'Discovery', 'Cmd&Ctrl']
tactic_counts = [17, 17, 14, 2]
colors_mitre = ['#2E86AB', '#C73E1D', '#F18F01', '#A23B72']
bars = axes[0,1].barh(tactics, tactic_counts, color=colors_mitre, 
                      edgecolor='black', linewidth=2)
axes[0,1].set_title('MITRE ATT&CK Taktik Dagilimi', fontsize=13, fontweight='bold', pad=10)
axes[0,1].set_xlabel('Olay Sayisi', fontsize=11)
axes[0,1].grid(axis='x', alpha=0.3, linestyle='--')
for i, v in enumerate(tactic_counts):
    axes[0,1].text(v+0.4, i, str(v), va='center', fontweight='bold', fontsize=11)

# Grafik 3
score_ranges = ['0-25\n(Dusuk)', '26-50\n(Orta)', '51-75\n(Yuksek)', '76-100\n(Kritik)']
score_counts = [8, 3, 5, 1]
colors_score = ['#6A994E', '#F18F01', '#C73E1D', '#8B0000']
bars = axes[1,0].bar(score_ranges, score_counts, color=colors_score, 
                     edgecolor='black', linewidth=2)
axes[1,0].set_title('Tehdit Skoru Dagilimi', fontsize=13, fontweight='bold', pad=10)
axes[1,0].set_ylabel('Oturum Sayisi', fontsize=11)
axes[1,0].grid(axis='y', alpha=0.3, linestyle='--')
for i, v in enumerate(score_counts):
    axes[1,0].text(i, v+0.2, str(v), ha='center', fontweight='bold', fontsize=11)

# Grafik 4
commands = ['ls', 'ps aux', 'whoami', 'pwd', 'uname']
cmd_counts = [8, 5, 3, 2, 2]
bars = axes[1,1].barh(commands, cmd_counts, color='#2E86AB', 
                      edgecolor='black', linewidth=2)
axes[1,1].set_title('En Sik Kullanilan Komutlar', fontsize=13, fontweight='bold', pad=10)
axes[1,1].set_xlabel('Kullanim Sayisi', fontsize=11)
axes[1,1].grid(axis='x', alpha=0.3, linestyle='--')
for i, v in enumerate(cmd_counts):
    axes[1,1].text(v+0.2, i, str(v), va='center', fontweight='bold', fontsize=11)

plt.tight_layout()
plt.savefig('/tmp/stats.png', dpi=300, bbox_inches='tight', facecolor='white')
plt.close()

# 3. PDF
doc = SimpleDocTemplate("FINAL_ARCHITECTURE_REPORT.pdf", pagesize=A4,
                        rightMargin=1.5*cm, leftMargin=1.5*cm,
                        topMargin=2*cm, bottomMargin=2*cm)
styles = getSampleStyleSheet()
story = []

title_style = ParagraphStyle('CT', parent=styles['Title'],
                             fontSize=22, spaceAfter=15, alignment=TA_CENTER)
heading_style = ParagraphStyle('CH', parent=styles['Heading1'],
                               fontSize=15, textColor=colors.HexColor('#2E86AB'),
                               spaceAfter=10, spaceBefore=10)

story.append(Paragraph("HONEYPOT CTI SISTEM MIMARISI", title_style))
story.append(Paragraph("Siber Tehdit Istihbarati Uretim Platformu", styles['Heading2']))
story.append(Spacer(1, 0.3*cm))

info_data = [
    ['Ogrenci', 'Cem Kilic - 220401044'],
    ['Danisman', 'Dr. Ogr. Uyesi Osman Durmaz'],
    ['Kurum', 'Istanbul Atlas Universitesi - Bilgisayar Muhendisligi'],
    ['Tarih', 'Ocak 2026'],
]
info_table = Table(info_data, colWidths=[5*cm, 13*cm])
info_table.setStyle(TableStyle([
    ('FONTSIZE', (0,0), (-1,-1), 10),
    ('TEXTCOLOR', (0,0), (0,-1), colors.HexColor('#2E86AB')),
    ('ALIGN', (0,0), (-1,-1), 'LEFT'),
    ('PADDING', (0,0), (-1,-1), 6),
]))
story.append(info_table)
story.append(Spacer(1, 0.5*cm))

story.append(Paragraph("1. SISTEM MIMARISI AKIS DIYAGRAMI", heading_style))
story.append(Image('/tmp/arch_flow.png', width=18*cm, height=12*cm))
story.append(PageBreak())

story.append(Paragraph("2. SISTEM ISTATISTIKLERI VE ANALIZ", heading_style))
story.append(Image('/tmp/stats.png', width=18*cm, height=12*cm))
story.append(Spacer(1, 0.5*cm))

story.append(Paragraph("3. TEKNIK MIMARI DETAYLARI", heading_style))
tech_detail = [
    ['Katman', 'Bilesen', 'Teknoloji', 'Gorev'],
    ['Layer 1', 'Network Gateway', 'Python Socket API', 'TCP dinleme, baglanti kabul'],
    ['Layer 2', 'Honeypot Core', 'Threading + Emulation', 'Telnet/SSH taklidi, sahte shell'],
    ['Layer 3', 'Data Pipeline', 'JSON + SHA256 + SQLite3', 'Log yazma, butunluk, saklama'],
    ['Layer 4', 'CTI Engine', 'Pandas + GeoIP2 + MITRE', 'Analiz, skorlama, taktik eslestirme'],
    ['Layer 5', 'Output', 'Flask + ReportLab', 'Dashboard + PDF rapor'],
]
tech_table = Table(tech_detail, colWidths=[2*cm, 3.5*cm, 5*cm, 7.5*cm])
tech_table.setStyle(TableStyle([
    ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1a1a2e')),
    ('TEXTCOLOR', (0,0), (-1,0), colors.white),
    ('FONTSIZE', (0,0), (-1,-1), 9),
    ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f0f4f8')]),
    ('GRID', (0,0), (-1,-1), 1, colors.grey),
    ('ALIGN', (0,0), (-1,-1), 'LEFT'),
    ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ('PADDING', (0,0), (-1,-1), 6),
]))
story.append(tech_table)
story.append(Spacer(1, 0.5*cm))

story.append(Paragraph("4. SISTEM OZELLIKLERI", heading_style))
features = [
    ['Ozellik', 'Aciklama', 'Durum'],
    ['Coklu Protokol', 'Telnet (2323) + SSH (2222) destegi', 'OK'],
    ['Sahte Shell', '20+ komuta gercekci yanit', 'OK'],
    ['Adli Bilisim', 'SHA-256 log butunluk kontrolu', 'OK'],
    ['Tehdit Skoru', '0-100 otomatik risk hesaplama', 'OK'],
    ['MITRE ATT&CK', 'T1078, T1110, T1082, T1049 eslestirme', 'OK'],
    ['Cografi Analiz', 'GeoIP2 ile IP -> Ulke/Sehir', 'OK'],
    ['Canli Dashboard', 'WebSocket ile gercek zamanli izleme', 'OK'],
    ['PDF Rapor', 'Otomatik CTI rapor uretimi', 'OK'],
]
features_table = Table(features, colWidths=[4*cm, 10*cm, 2*cm])
features_table.setStyle(TableStyle([
    ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#2E86AB')),
    ('TEXTCOLOR', (0,0), (-1,0), colors.white),
    ('FONTSIZE', (0,0), (-1,-1), 9),
    ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.HexColor('#e8f4f8'), colors.white]),
    ('GRID', (0,0), (-1,-1), 1, colors.grey),
    ('ALIGN', (0,0), (-1,-1), 'LEFT'),
    ('ALIGN', (2,0), (2,-1), 'CENTER'),
    ('PADDING', (0,0), (-1,-1), 6),
]))
story.append(features_table)

doc.build(story)
print("[OK] Final Report: FINAL_ARCHITECTURE_REPORT.pdf")
