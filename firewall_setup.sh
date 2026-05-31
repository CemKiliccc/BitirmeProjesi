#!/bin/bash

echo "============================================"
echo "   FIREWALL KURALLARI AYARLANIYOR..."
echo "============================================"

# UFW aktif et
sudo ufw --force enable

# Varsayılan: gelen trafiği engelle
sudo ufw default deny incoming
sudo ufw default allow outgoing

# SSH (gerçek) — yönetim için
sudo ufw allow 22/tcp
echo "  [OK] Port 22 (SSH yonetim) acildi"

# Honeypot portları
sudo ufw allow 2323/tcp
echo "  [OK] Port 2323 (Telnet Honeypot) acildi"

sudo ufw allow 2222/tcp
echo "  [OK] Port 2222 (SSH Honeypot) acildi"

sudo ufw allow 8080/tcp
echo "  [OK] Port 8080 (HTTP Honeypot) acildi"

sudo ufw allow 2121/tcp
echo "  [OK] Port 2121 (FTP Honeypot) acildi"

# Dashboard — sadece localhost veya VPN'den erişim
# Dışarıdan erişim istemiyorsan bu kapalı kalsın
# sudo ufw allow 5000/tcp

echo ""
echo "  [!] Dashboard (5000) dısarıya KAPALI"
echo "  [!] Nginx ile SSL eklenecek"
echo ""

# Mevcut kuralları göster
sudo ufw status verbose

echo "============================================"
