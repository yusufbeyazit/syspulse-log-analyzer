# SysPulse - Windows & Sunucu Sistem Sağlığı ve Log Anomali Analiz Otomasyonu (MVP)

Windows Event Viewer kritik loglarını, sistem kaynak metriklerini ve kritik servis durumlarını toplayıp SQLite üzerinde anomali analizi ve alarm üreten hafif otomasyon aracı.

## MVP Yapılacaklar Listesi

- [x] Veri toplayıcı (PowerShell Get-WinEvent + Python psutil -> 3 tablolu idempotent SQLite)
- [ ] İstatistiksel anomali tespiti, Windows Event ID kök neden kural sözlüğü ve SQLite alarm tekilleştirme (cooldown)
- [ ] Tek komutluk sentetik çoklu sunucu arıza üreteci + Telegram/Webhook bildirim tetikleyici
- [ ] Tek sayfalık sade Streamlit canlı izleme paneli + isteğe bağlı maskelenmiş (PII temizlenmiş) LLM özeti
- [ ] Mimari diyagram, güvenlik/maskeleme notu ve 90 saniyelik canlı demo videosu

## Hızlı Başlangıç

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe collector.py
```
