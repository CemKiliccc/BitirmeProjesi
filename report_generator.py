import sqlite3
import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.units import cm
from reportlab.lib.enums import TA_CENTER
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

# Türkçe font kayıt
pdfmetrics.registerFont(TTFont('DejaVu', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'))
pdfmetrics.registerFont(TTFont('DejaVuBold', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'))

DB = "/home/vboxuser/honeypot/honeypot.db"

def get_all_data():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    data = {}
    cur.execute("SELECT COUNT(*) FROM sessions"); data["total"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(DISTINCT src_ip) FROM sessions"); data["unique_ips"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM commands WHERE command != ''"); data["total_cmds"] = cur.fetchone()[0]
    cur.execute("SELECT MIN(timestamp), MAX(timestamp) FROM sessions")
    r = cur.fetchone(); data["start"] = r[0][:16] if r[0] else "-"; data["end"] = r[1][:16] if r[1] else "-"
    cur.execute("SELECT COUNT(*) FROM sessions WHERE protocol='Telnet'"); data["telnet_count"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM sessions WHERE protocol='SSH'"); data["ssh_count"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM sessions WHERE protocol='HTTP'"); data["http_count"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM sessions WHERE protocol='FTP'"); data["ftp_count"] = cur.fetchone()[0]
    cur.execute("SELECT password, COUNT(*) as c FROM sessions GROUP BY password ORDER BY c DESC LIMIT 5")
    data["top_passwords"] = cur.fetchall()
    cur.execute("SELECT command, COUNT(*) as c FROM commands WHERE command != '' GROUP BY command ORDER BY c DESC LIMIT 5")
    data["top_commands"] = cur.fetchall()
    cur.execute("SELECT timestamp, src_ip, username, password, protocol FROM sessions ORDER BY timestamp DESC LIMIT 10")
    data["recent_sessions"] = cur.fetchall()
    try:
        cur.execute("SELECT COUNT(*) FROM http_sessions"); data["http_total"] = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM http_sessions WHERE attacks != '[]'"); data["http_attacks"] = cur.fetchone()[0]
        cur.execute("SELECT path, COUNT(*) as c FROM http_sessions GROUP BY path ORDER BY c DESC LIMIT 5")
        data["top_paths"] = cur.fetchall()
    except:
        data["http_total"] = 0; data["http_attacks"] = 0; data["top_paths"] = []
    try:
        cur.execute("SELECT COUNT(*) FROM ftp_sessions"); data["ftp_total"] = cur.fetchone()[0]
        cur.execute("SELECT username, password, attempts FROM ftp_sessions ORDER BY attempts DESC LIMIT 5")
        data["top_ftp"] = cur.fetchall()
    except:
        data["ftp_total"] = 0; data["top_ftp"] = []
    try:
        cur.execute("SELECT COUNT(*) FROM ml_results WHERE is_anomaly=1"); data["anomaly_count"] = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM ml_results"); data["ml_total"] = cur.fetchone()[0]
        cur.execute("SELECT m.timestamp,m.src_ip,s.username,s.password,m.anomaly_score,m.prediction FROM ml_results m JOIN sessions s ON m.session_id=s.session_id WHERE m.is_anomaly=1 ORDER BY m.anomaly_score DESC LIMIT 5")
        data["top_anomalies"] = cur.fetchall()
    except:
        data["anomaly_count"] = 0; data["ml_total"] = 0; data["top_anomalies"] = []
    conn.close()
    return data

def make_table(table_data, col_widths, header_color):
    t = Table(table_data, colWidths=col_widths)
    style = [
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor(header_color)),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('FONTNAME', (0,0), (-1,0), 'DejaVuBold'),
        ('FONTNAME', (0,1), (-1,-1), 'DejaVu'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f5f5f5')]),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('PADDING', (0,0), (-1,-1), 5),
    ]
    t.setStyle(TableStyle(style))
    return t

def generate_report():
    data = get_all_data()
    filename = f"honeypot_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

    doc = SimpleDocTemplate(filename, pagesize=A4,
        rightMargin=1.5*cm, leftMargin=1.5*cm,
        topMargin=2*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle('T', fontName='DejaVuBold', fontSize=20,
        textColor=colors.HexColor('#1a1a2e'), spaceAfter=10, alignment=TA_CENTER)
    sub_style = ParagraphStyle('S', fontName='DejaVu', fontSize=12,
        textColor=colors.HexColor('#2E86AB'), spaceAfter=8, alignment=TA_CENTER)
    h1_style = ParagraphStyle('H1', fontName='DejaVuBold', fontSize=13,
        textColor=colors.HexColor('#2E86AB'), spaceAfter=8, spaceBefore=12)
    h2_style = ParagraphStyle('H2', fontName='DejaVuBold', fontSize=11,
        textColor=colors.HexColor('#A23B72'), spaceAfter=6, spaceBefore=8)
    normal_style = ParagraphStyle('N', fontName='DejaVu', fontSize=10)

    story = []

    # Başlık
    story.append(Paragraph("HONEYPOT CTI ANALİZ RAPORU", title_style))
    story.append(Paragraph("Siber Tehdit İstihbaratı Üretim Sistemi", sub_style))
    story.append(Spacer(1, 0.3*cm))

    # Proje bilgisi
    info = [
        ['Öğrenci', 'Cem Kılıç — 220401044'],
        ['Danışman', 'Dr. Öğr. Üyesi Osman Durmaz'],
        ['Kurum', 'İstanbul Atlas Üniversitesi'],
        ['Rapor Tarihi', datetime.datetime.now().strftime('%d.%m.%Y %H:%M')],
        ['Analiz Dönemi', f"{data['start']} → {data['end']}"],
    ]
    info_t = Table(info, colWidths=[5*cm, 13*cm])
    info_t.setStyle(TableStyle([
        ('FONTNAME', (0,0), (-1,-1), 'DejaVu'),
        ('FONTNAME', (0,0), (0,-1), 'DejaVuBold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('TEXTCOLOR', (0,0), (0,-1), colors.HexColor('#2E86AB')),
        ('PADDING', (0,0), (-1,-1), 4),
    ]))
    story.append(info_t)
    story.append(Spacer(1, 0.5*cm))

    # 1. Yönetici Özeti
    story.append(Paragraph("1. YÖNETİCİ ÖZETİ", h1_style))
    summary = [
        ['Metrik', 'Değer'],
        ['Toplam Bağlantı', str(data['total'])],
        ['Benzersiz IP Adresi', str(data['unique_ips'])],
        ['Toplam Komut', str(data['total_cmds'])],
        ['Telnet Bağlantısı', str(data['telnet_count'])],
        ['SSH Bağlantısı', str(data['ssh_count'])],
        ['HTTP İsteği', str(data['http_total'])],
        ['FTP Oturumu', str(data['ftp_total'])],
        ['AI Anomali Tespiti', f"{data['anomaly_count']} / {data['ml_total']}"],
    ]
    story.append(make_table(summary, [8*cm, 10*cm], '#2E86AB'))
    story.append(Spacer(1, 0.5*cm))

    # 2. Protokol Dağılımı
    story.append(Paragraph("2. PROTOKOL DAĞILIMI", h1_style))
    proto_data = [
        ['Protokol', 'Port', 'Bağlantı Sayısı', 'Oran'],
        ['Telnet', '2323', str(data['telnet_count']), f"%{data['telnet_count']/max(data['total'],1)*100:.1f}"],
        ['SSH', '2222', str(data['ssh_count']), f"%{data['ssh_count']/max(data['total'],1)*100:.1f}"],
        ['HTTP', '8080', str(data['http_count']), f"%{data['http_count']/max(data['total'],1)*100:.1f}"],
        ['FTP', '2121', str(data['ftp_count']), f"%{data['ftp_count']/max(data['total'],1)*100:.1f}"],
    ]
    story.append(make_table(proto_data, [4*cm, 3*cm, 5*cm, 6*cm], '#A23B72'))
    story.append(Spacer(1, 0.5*cm))

    # 3. En Sık Parolalar
    story.append(Paragraph("3. EN SIK DENENEN PAROLALAR", h1_style))
    pwd_data = [['Sıra', 'Parola', 'Deneme Sayısı']]
    for i, (pwd, cnt) in enumerate(data['top_passwords'], 1):
        pwd_data.append([str(i), pwd, str(cnt)])
    story.append(make_table(pwd_data, [2*cm, 10*cm, 6*cm], '#C73E1D'))
    story.append(Spacer(1, 0.5*cm))

    # 4. En Sık Komutlar
    story.append(Paragraph("4. EN SIK KULLANILAN KOMUTLAR", h1_style))
    MITRE_MAP = {
        'ls':'Discovery (T1082)', 'pwd':'Discovery (T1082)',
        'whoami':'Discovery (T1082)', 'id':'Discovery (T1082)',
        'uname':'Discovery (T1082)', 'ps aux':'Discovery (T1057)',
        'netstat':'Discovery (T1049)', 'ifconfig':'Discovery (T1049)',
        'cat /etc/passwd':'Credential Access (T1552)',
        'wget':'Command & Control (T1071)', 'curl':'Command & Control (T1071)',
    }
    cmd_data = [['Sıra', 'Komut', 'Kullanım', 'MITRE Taktik']]
    for i, (cmd, cnt) in enumerate(data['top_commands'], 1):
        tactic = MITRE_MAP.get(cmd, 'Unknown')
        cmd_data.append([str(i), cmd, str(cnt), tactic])
    story.append(make_table(cmd_data, [2*cm, 5*cm, 3*cm, 8*cm], '#6A994E'))
    story.append(Spacer(1, 0.5*cm))

    # 5. HTTP Analizi
    story.append(Paragraph("5. HTTP HONEYPOT ANALİZİ", h1_style))
    http_summary = [
        ['Metrik', 'Değer'],
        ['Toplam HTTP İsteği', str(data['http_total'])],
        ['Saldırı İçeren İstekler', str(data['http_attacks'])],
    ]
    story.append(make_table(http_summary, [8*cm, 10*cm], '#A23B72'))
    story.append(Spacer(1, 0.3*cm))
    if data['top_paths']:
        story.append(Paragraph("En Çok İstenen URL Yolları", h2_style))
        path_data = [['URL Yolu', 'İstek Sayısı']]
        for path, cnt in data['top_paths']:
            path_data.append([path, str(cnt)])
        story.append(make_table(path_data, [12*cm, 6*cm], '#A23B72'))
    story.append(Spacer(1, 0.5*cm))

    # 6. FTP Analizi
    story.append(Paragraph("6. FTP HONEYPOT ANALİZİ", h1_style))
    ftp_summary = [['Metrik', 'Değer'], ['Toplam FTP Oturumu', str(data['ftp_total'])]]
    story.append(make_table(ftp_summary, [8*cm, 10*cm], '#F18F01'))
    story.append(Spacer(1, 0.3*cm))
    if data['top_ftp']:
        story.append(Paragraph("En Çok Denenen FTP Kimlik Bilgileri", h2_style))
        ftp_data = [['Kullanıcı Adı', 'Parola', 'Deneme Sayısı']]
        for user, pwd, attempts in data['top_ftp']:
            ftp_data.append([user, pwd, str(attempts)])
        story.append(make_table(ftp_data, [6*cm, 6*cm, 6*cm], '#F18F01'))
    story.append(Spacer(1, 0.5*cm))

    # 7. AI Anomali Tespiti
    story.append(Paragraph("7. YAPAY ZEKA ANOMALİ TESPİTİ (Isolation Forest)", h1_style))
    ai_summary = [
        ['Metrik', 'Değer'],
        ['Analiz Edilen Oturum', str(data['ml_total'])],
        ['Tespit Edilen Anomali', str(data['anomaly_count'])],
        ['Normal Oturum', str(data['ml_total'] - data['anomaly_count'])],
        ['Anomali Oranı', f"%{data['anomaly_count']/max(data['ml_total'],1)*100:.1f}"],
        ['Kullanılan Algoritma', 'Isolation Forest (scikit-learn)'],
        ['Feature Sayısı', '10 özellik vektörü'],
    ]
    story.append(make_table(ai_summary, [8*cm, 10*cm], '#ff9f43'))
    story.append(Spacer(1, 0.3*cm))
    if data['top_anomalies']:
        story.append(Paragraph("En Yüksek Skorlu Anomaliler", h2_style))
        anomaly_data = [['Zaman', 'IP', 'Kullanıcı', 'Parola', 'AI Skor', 'Durum']]
        for ts, ip, user, pwd, score, pred in data['top_anomalies']:
            anomaly_data.append([ts[11:19], ip, user, pwd, f"{score:.1f}", pred])
        story.append(make_table(anomaly_data, [2.5*cm, 3*cm, 3*cm, 3.5*cm, 2*cm, 4*cm], '#ff9f43'))
    story.append(Spacer(1, 0.5*cm))

    # 8. Son Bağlantılar
    story.append(Paragraph("8. SON BAĞLANTILAR", h1_style))
    sess_data = [['Zaman', 'IP', 'Kullanıcı', 'Parola', 'Protokol']]
    for ts, ip, user, pwd, proto in data['recent_sessions']:
        sess_data.append([ts[11:19], ip, user, pwd, proto or 'Telnet'])
    story.append(make_table(sess_data, [2.5*cm, 3*cm, 3.5*cm, 4*cm, 5*cm], '#1a1a2e'))
    story.append(Spacer(1, 0.5*cm))

    # 9. MITRE ATT&CK
    story.append(Paragraph("9. MITRE ATT&CK TAKTİK ÖZETİ", h1_style))
    mitre_data = [
        ['Taktik', 'Teknik', 'Açıklama'],
        ['Initial Access', 'T1078', 'Geçersiz kimlik bilgisi denemeleri'],
        ['Credential Access', 'T1110', 'Brute-force parola saldırıları'],
        ['Credential Access', 'T1110.001', 'Zayıf/varsayılan parola kullanımı'],
        ['Discovery', 'T1082', 'Sistem bilgisi toplama komutları'],
        ['Discovery', 'T1049', 'Ağ bağlantısı keşfi'],
        ['Discovery', 'T1057', 'Proses keşif komutları'],
        ['Command & Control', 'T1071', 'wget, curl, nc komutları'],
        ['Execution', 'T1059', 'Komut kabuğu kullanımı'],
    ]
    story.append(make_table(mitre_data, [4*cm, 3*cm, 11*cm], '#1a1a2e'))

    doc.build(story)
    print(f"[✓] Rapor oluşturuldu: {filename}")
    return filename

generate_report()
