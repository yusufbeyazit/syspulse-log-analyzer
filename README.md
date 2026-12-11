# SysPulse - Windows & Sunucu Sistem Sağlığı ve Log Anomali Analiz Otomasyonu (MVP)

Windows Event Viewer kritik loglarını, sistem kaynak metriklerini ve kritik servis durumlarını toplayıp SQLite üzerinde anomali analizi ve alarm üreten hafif otomasyon aracı.

## MVP Yapılacaklar Listesi

- [x] Veri toplayıcı (PowerShell Get-WinEvent + Python psutil -> 3 tablolu idempotent SQLite)
- [x] İstatistiksel anomali tespiti, Windows Event ID kök neden kural sözlüğü ve SQLite alarm tekilleştirme (cooldown)
- [x] Tek komutluk sentetik çoklu sunucu arıza üreteci + Telegram/Webhook bildirim tetikleyici
- [x] Tek sayfalık sade Streamlit canlı izleme paneli + isteğe bağlı maskelenmiş (PII temizlenmiş) LLM özeti
- [ ] 90 saniyelik canlı demo videosu (mimari diyagram ve anonim ekran görüntüleri eklendi)

## Mimari Akış

```mermaid
flowchart LR
    A["Windows Event Viewer + psutil"] --> B["collector.py / simulator.py"]
    B --> C[("SQLite WAL (syspulse.db)")]
    C --> D["analyzer.py (Event ID Kuralları + Z-Score + Cooldown)"]
    D --> C
    C --> E["notifier.py (Telegram / Webhook)"]
    C --> F["dashboard.py (Streamlit Paneli)"]
    F --> G["llm_advisor.py (PII Maskeli AI Özeti)"]
```

## Ekran Görüntüleri (Anonimleştirilmiş Sentetik Veri)

Tüm ekran görüntüleri gerçek kişisel makine verilerinden tamamen yalıtılmış sentetik `NDC-*` veri merkezi senaryoları üzerinde üretilmiştir; kişisel sunucu adı, IP veya kullanıcı verisi içermez.

### 1. Filo Sağlığı, Saatlik Hata Trendi ve Kaynak Kullanımı
![SysPulse Genel Bakış ve Filo Sağlığı](docs/screenshots/dashboard-overview.png)

### 2. Aktif Uyarılar ve PII Maskeli AI Kök Neden Özeti
![SysPulse Aktif Uyarılar ve PII Maskeli AI Özeti](docs/screenshots/alerts-and-masked-ai.png)

## Hızlı Başlangıç

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe collector.py
.\.venv\Scripts\python.exe simulator.py
.\.venv\Scripts\python.exe analyzer.py
.\.venv\Scripts\python.exe notifier.py --dry-run
.\.venv\Scripts\python.exe -m streamlit run dashboard.py
.\.venv\Scripts\python.exe simulator.py --reset
```

## Güvenlik ve Veri Maskeleme

- Tüm Event ID kök neden kuralları ve eşik/z-score kontrolleri tamamen çevrimdışı çalışır.
- İsteğe bağlı LLM özeti (`llm_advisor.py`) yalnızca kullanıcı panelden düğmeye bastığında ve `GEMINI_API_KEY` veya `OPENAI_API_KEY` tanımlıysa çalışır.
- Dış modele asla ham Windows logu gönderilmez; sunucu adları (`[HOST]`), IPv4 adresleri (`[IP]`), MAC adresleri (`[MAC]`), e-postalar (`[EMAIL]`) ve Windows kullanıcı yolları (`[USER]`) gönderim öncesi maskelenip ekranda kullanıcıya gösterilir.

## Testler ve Bildirim Ortam Değişkenleri

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

İsteğe bağlı canlı bildirim için `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` veya `SYSPULSE_WEBHOOK_URL` ortam değişkenlerini tanımlayıp `.\.venv\Scripts\python.exe notifier.py` komutunu çalıştırabilirsin.
