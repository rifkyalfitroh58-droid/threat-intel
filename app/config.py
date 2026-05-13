"""
THREAT INTEL — config.py
Konfigurasi global sistem deteksi ancaman & disinformasi
"""
import os

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))
except ImportError:
    pass

BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR    = os.path.join(BASE_DIR, "data")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
DB_PATH     = os.path.join(DATA_DIR, "threat_intel.db")

# ── NewsAPI Key ───────────────────────────────────────────────────────────────
# Cara 1: isi langsung di sini
# Cara 2: buat file .env → NEWS_API_KEY=xxx
# Cara 3: Streamlit Secrets → NEWS_API_KEY = "xxx"
NEWS_API_KEY = os.getenv("NEWS_API_KEY", "isi_api_key_kamu_di_sini")

# ── Threshold skor ancaman ────────────────────────────────────────────────────
THREAT_LEVELS = {
    "CRITICAL": (80, 100, "🔴 KRITIS",  "#E74C3C"),
    "HIGH":     (60,  79, "🟠 TINGGI",  "#E67E22"),
    "MEDIUM":   (40,  59, "🟡 SEDANG",  "#F39C12"),
    "LOW":      ( 0,  39, "🟢 RENDAH",  "#2ECC71"),
}

# ── Kategori ancaman ──────────────────────────────────────────────────────────
THREAT_CATEGORIES = {
    "HOAX":       {"label": "Hoaks & Disinformasi", "color": "#E74C3C", "icon": "⚠"},
    "HATE":       {"label": "Ujaran Kebencian",      "color": "#E67E22", "icon": "🔥"},
    "PROVOKASI":  {"label": "Provokasi",             "color": "#F39C12", "icon": "⚡"},
    "MANIPULASI": {"label": "Manipulasi Opini",      "color": "#9B59B6", "icon": "🎭"},
    "NORMAL":     {"label": "Normal",                "color": "#2ECC71", "icon": "✓"},
}

# ── Keyword database hoaks & ancaman Indonesia ────────────────────────────────
HOAX_KEYWORDS = [
    # Framing manipulatif
    "terbukti", "faktanya", "yang sebenarnya", "disembunyikan",
    "rahasia", "konspirasi", "illuminati", "new world order",
    "agenda tersembunyi", "mereka tidak mau kamu tahu",
    # Klaim palsu umum
    "vaksin berbahaya", "vaksin membunuh", "5g berbahaya",
    "covid buatan", "plandemi", "depopulasi",
    "dajjal", "akhir zaman", "kiamat sudah dekat",
    # Clickbait ekstrem
    "viral!!!", "segera sebarkan", "jangan sampai terhapus",
    "share sebelum dihapus", "breaking news palsu",
    # Politik
    "kecurangan pemilu", "pilpres dicurangi", "suara dicuri",
    "penghitungan curang", "manipulasi hasil",
]

HATE_KEYWORDS = [
    # SARA
    "kafir", "munafik", "pengkhianat bangsa", "antek asing",
    "dasar cina", "dasar yahudi", "pribumi vs pendatang",
    "usir", "bunuh", "habisi", "ganyang",
    # Dehumanisasi
    "babi", "anjing", "monyet", "binatang",
    "sampah masyarakat", "parasit", "hama",
    # Provokasi kekerasan
    "perang saudara", "revolusi berdarah", "angkat senjata",
    "lawan", "jihad melawan", "basmi",
]

PROVOKASI_KEYWORDS = [
    "bangkit", "lawan rezim", "turunkan", "gulingkan",
    "people power", "massa turun", "demo besar",
    "ultimatum", "peringatan keras", "tidak akan diam",
    "rakyat marah", "sudah cukup", "habis kesabaran",
]

# ── Platform sumber ───────────────────────────────────────────────────────────
PLATFORMS = {
    "twitter":  {"label": "Twitter/X",    "color": "#1DA1F2"},
    "telegram": {"label": "Telegram",     "color": "#0088CC"},
    "news":     {"label": "Berita Online", "color": "#4FC3F7"},
    "facebook": {"label": "Facebook",     "color": "#4267B2"},
    "youtube":  {"label": "YouTube",      "color": "#FF0000"},
}

# ── Keyword monitoring default ────────────────────────────────────────────────
DEFAULT_MONITOR_KEYWORDS = [
    "hoaks", "hoax", "disinformasi", "misinformasi",
    "hate speech", "ujaran kebencian", "provokasi",
    "pemilu curang", "konspirasi indonesia",
]
