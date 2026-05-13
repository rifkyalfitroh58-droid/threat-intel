# ⚠ THREAT INTEL Dashboard v1.0

Sistem deteksi ancaman dan disinformasi di ruang digital Indonesia.
Monitor hoaks, hate speech, dan narasi provokatif secara otomatis dari berbagai sumber publik.

---

## Fitur Utama

- **Hoax Detector** — skor 0-100 untuk setiap konten berdasarkan pola bahasa manipulatif
- **Hate Speech Classifier** — deteksi ujaran kebencian berbasis SARA & kekerasan (Bahasa Indonesia)
- **Provokasi Detector** — identifikasi narasi yang mendorong ketidakstabilan
- **Narrative Clustering** — kelompokkan konten serupa menjadi narasi yang bisa dilacak
- **Spread Rate Tracker** — ukur kecepatan dan tren penyebaran konten berbahaya
- **Alert System** — riwayat semua ancaman yang terdeteksi dengan skor dan kategori
- **Laporan Otomatis** — export laporan .txt dan data .csv

---

## Cara Install & Jalankan

### Langkah 1 — Clone / ekstrak project
```bash
cd threat-intel
```

### Langkah 2 — Buat virtual environment
```bash
python -m venv venv

# Windows:
venv\Scripts\activate
# Mac/Linux:
source venv/bin/activate
```

### Langkah 3 — Install dependencies
```bash
pip install -r requirements.txt
```

### Langkah 4 — Isi API key
Buka `app/config.py`, ganti:
```python
NEWS_API_KEY = os.getenv("NEWS_API_KEY", "isi_api_key_kamu_di_sini")
```
Dengan API key dari **newsapi.org/register** (gratis).

Atau buat file `.env`:
```
NEWS_API_KEY=api_key_kamu
```

### Langkah 5 — Jalankan
```bash
streamlit run app/dashboard.py
```

Buka di browser: `http://localhost:8501`

---

## Deploy ke Streamlit Cloud

1. Upload ke GitHub (repo private atau public)
2. Buka share.streamlit.io → New app
3. Set **Main file path**: `app/dashboard.py`
4. Di **Advanced settings → Secrets**, tambahkan:
   ```toml
   NEWS_API_KEY = "api_key_kamu"
   ```
5. Klik Deploy

---

## Cara Pakai

1. Di sidebar, ketik keyword yang ingin dimonitor
   - Contoh: `hoaks vaksin`, `pemilu curang`, `hate speech`, `konspirasi`
2. Pilih jumlah artikel (20 / 50 / 100)
3. Klik **Mulai Monitor**
4. Sistem otomatis ambil berita, analisis ancaman, dan tampilkan di dashboard

---

## Struktur Folder

```
threat-intel/
├── app/
│   ├── dashboard.py     ← Dashboard utama Streamlit
│   ├── analyzer.py      ← Engine NLP: hoax, hate speech, provokasi
│   ├── fetcher.py       ← Ambil data dari NewsAPI
│   ├── database.py      ← Semua operasi SQLite
│   └── config.py        ← Konfigurasi & keyword database
├── data/
│   └── threat_intel.db  ← Database SQLite (dibuat otomatis)
├── reports/             ← Folder laporan
├── requirements.txt
├── .env.example
└── README.md
```

---

## Skor Ancaman

| Level | Skor | Warna |
|-------|------|-------|
| 🔴 KRITIS | 80-100 | Merah |
| 🟠 TINGGI | 60-79  | Oranye |
| 🟡 SEDANG | 40-59  | Kuning |
| 🟢 RENDAH | 0-39   | Hijau |

---

Bagian dari ekosistem **OSINT Intelligence Suite** — Project A (Person Intel) · **Project B (Threat Intel)** · Project C (Geo Intel) · Project D (Media Intel)
