from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas
from reportlab.platypus import Table, TableStyle

c = canvas.Canvas("system_architecture_pro.pdf", pagesize=A4)
w, h = A4

# Başlık
c.setFont("Helvetica-Bold", 20)
c.drawCentredString(w/2, h-2*cm, "Honeypot CTI Sistem Mimarisi")
c.setFont("Helvetica", 10)
c.drawCentredString(w/2, h-2.5*cm, "İstanbul Atlas Üniversitesi - Bilgisayar Mühendisliği")

y = h - 4*cm

# Katman 1: Giriş
c.setFillColorRGB(0.12, 0.42, 0.98)
c.roundRect(2*cm, y-1.2*cm, 17*cm, 1*cm, 0.2*cm, fill=1)
c.setFillColor(colors.white)
c.setFont("Helvetica-Bold", 12)
c.drawCentredString(w/2, y-0.6*cm, "KATMAN 1: Ağ Giriş Noktası")
c.setFont("Helvetica", 9)
c.drawCentredString(w/2, y-0.9*cm, "Saldırgan → Port 2323 (Telnet) / 2222 (SSH)")

y -= 2.5*cm

# Katman 2: Honeypot
c.setFillColorRGB(0.89, 0.70, 0.26)
c.roundRect(2*cm, y-1.5*cm, 17*cm, 1.3*cm, 0.2*cm, fill=1)
c.setFillColor(colors.black)
c.setFont("Helvetica-Bold", 12)
c.drawCentredString(w/2, y-0.5*cm, "KATMAN 2: Honeypot Çekirdeği")
c.setFont("Helvetica", 9)
c.drawCentredString(4*cm, y-0.85*cm, "• Python Socket API")
c.drawCentredString(10.5*cm, y-0.85*cm, "• Protokol Taklidi (Telnet/SSH)")
c.drawCentredString(16.5*cm, y-0.85*cm, "• Sahte Shell (20+ komut)")
c.drawCentredString(w/2, y-1.2*cm, "Çıktı: IP, timestamp, username, password, commands")

y -= 2.5*cm

# Katman 3: Veri İşleme
c.setFillColorRGB(0.25, 0.73, 0.31)
c.roundRect(2*cm, y-1.5*cm, 17*cm, 1.3*cm, 0.2*cm, fill=1)
c.setFillColor(colors.black)
c.setFont("Helvetica-Bold", 12)
c.drawCentredString(w/2, y-0.5*cm, "KATMAN 3: Veri Toplama ve Saklama")
c.setFont("Helvetica", 9)
c.drawCentredString(5*cm, y-0.85*cm, "• JSONL Loglama")
c.drawCentredString(10.5*cm, y-0.85*cm, "• SHA-256 Bütünlük Kontrolü")
c.drawCentredString(16*cm, y-0.85*cm, "• SQLite Veritabanı")
c.drawCentredString(w/2, y-1.2*cm, "Tablolar: sessions, commands, threat_scores")

y -= 2.5*cm

# Katman 4: Analiz
c.setFillColorRGB(0.64, 0.44, 0.97)
c.roundRect(2*cm, y-1.8*cm, 17*cm, 1.6*cm, 0.2*cm, fill=1)
c.setFillColor(colors.black)
c.setFont("Helvetica-Bold", 12)
c.drawCentredString(w/2, y-0.5*cm, "KATMAN 4: Tehdit Analizi ve CTI Üretimi")
c.setFont("Helvetica", 9)
c.drawCentredString(4.5*cm, y-0.85*cm, "• Davranış Analizi (Pandas)")
c.drawCentredString(10.5*cm, y-0.85*cm, "• Tehdit Skoru (0-100)")
c.drawCentredString(16.5*cm, y-0.85*cm, "• GeoIP2 Analiz")
c.drawCentredString(4.5*cm, y-1.2*cm, "• MITRE ATT&CK Eşleştirme")
c.drawCentredString(10.5*cm, y-1.2*cm, "• Komut Patern Çıkarımı")
c.drawCentredString(16.5*cm, y-1.2*cm, "• IP Reputasyon")
c.drawCentredString(w/2, y-1.55*cm, "Çıktı: Discovery, Credential Access, Command & Control taktikleri")

y -= 3*cm

# Katman 5: Görselleştirme
c.setFillColorRGB(0.97, 0.32, 0.29)
c.roundRect(2*cm, y-1.5*cm, 17*cm, 1.3*cm, 0.2*cm, fill=1)
c.setFillColor(colors.white)
c.setFont("Helvetica-Bold", 12)
c.drawCentredString(w/2, y-0.5*cm, "KATMAN 5: Çıktı ve Raporlama")
c.setFont("Helvetica", 9)
c.drawCentredString(5.5*cm, y-0.85*cm, "• Web Dashboard (Flask + WebSocket)")
c.drawCentredString(13.5*cm, y-0.85*cm, "• PDF Rapor (ReportLab)")
c.drawCentredString(5.5*cm, y-1.2*cm, "• Canlı Log + Chart.js Grafikler")
c.drawCentredString(13.5*cm, y-1.2*cm, "• İnteraktif Harita (Folium)")

y -= 2.5*cm

# Teknoloji Stack
c.setFillColor(colors.black)
c.setFont("Helvetica-Bold", 11)
c.drawString(2*cm, y, "Kullanılan Teknolojiler:")
c.setFont("Helvetica", 9)
tech_data = [
    ["Katman", "Teknoloji", "Amaç"],
    ["Network", "Python Socket", "TCP sunucu, protokol taklidi"],
    ["Logging", "JSON + hashlib", "Veri saklama + adli bütünlük"],
    ["Database", "SQLite3", "Yapılandırılmış veri saklama"],
    ["Analysis", "Pandas + GeoIP2", "Davranış analizi + coğrafi konum"],
    ["CTI", "MITRE ATT&CK API", "Taktik eşleştirme"],
    ["Dashboard", "Flask + SocketIO + Chart.js", "Canlı izleme"],
    ["Report", "ReportLab", "PDF rapor üretimi"],
]

table = Table(tech_data, colWidths=[3.5*cm, 7*cm, 6.5*cm])
table.setStyle(TableStyle([
    ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1a1a2e')),
    ('TEXTCOLOR', (0,0), (-1,0), colors.white),
    ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
    ('FONTSIZE', (0,0), (-1,-1), 8),
    ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f0f4f8')]),
    ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
    ('ALIGN', (0,0), (-1,-1), 'LEFT'),
    ('PADDING', (0,0), (-1,-1), 4),
]))

table.wrapOn(c, w, h)
table.drawOn(c, 2*cm, y-7*cm)

# Alt bilgi
c.setFont("Helvetica", 8)
c.drawCentredString(w/2, 1.5*cm, "Cem Kılıç - 220401044")
c.drawCentredString(w/2, 1*cm, "Danışman: Dr. Öğr. Üyesi Osman Durmaz")

c.save()
print("[✓] Profesyonel mimari diyagram: system_architecture_pro.pdf")
