"""
THREAT INTEL — analyzer.py
Engine analisis ancaman: hoax detection, hate speech, sentiment, spread rate
"""
import re
import math
from collections import Counter
from datetime import datetime
from typing import Optional
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (
    HOAX_KEYWORDS, HATE_KEYWORDS, PROVOKASI_KEYWORDS,
    THREAT_LEVELS, THREAT_CATEGORIES
)

# ── Opsional: TextBlob ────────────────────────────────────────────────────────
try:
    from textblob import TextBlob
    TEXTBLOB_OK = True
except ImportError:
    TEXTBLOB_OK = False


# ═════════════════════════════════════════════════════════════════════════════
# HOAX SCORE ENGINE
# ═════════════════════════════════════════════════════════════════════════════

# Pola bahasa manipulatif
MANIPULATIVE_PATTERNS = [
    r'\b(terbukti|faktanya|sebenarnya)\b',
    r'\b(segera sebarkan|jangan sampai terhapus|share sebelum dihapus)\b',
    r'\b(mereka tidak mau|disembunyikan|rahasia besar)\b',
    r'\b(viral|breaking)\s*!{2,}',
    r'\b(100%|sudah terbukti|tidak bisa dibantah)\b',
    r'(kata dokter|menurut ilmuwan|penelitian membuktikan)\s+bahwa',
    r'\b(awas|waspada|hati-hati)\b.{0,30}\b(bahaya|mematikan|berbahaya)\b',
]

# Pola klaim tidak terverifikasi
UNVERIFIED_PATTERNS = [
    r'\b(katanya|konon|kabarnya|beredar)\b',
    r'\b(sumber terpercaya|orang dalam|insider)\b',
    r'tanpa\s+(bukti|sumber|referensi)',
]

def compute_hoax_score(text: str, title: str = "") -> dict:
    """
    Hitung hoax score 0–100 dari teks konten.
    Return dict berisi total score dan breakdown per komponen.
    """
    full_text = (title + " " + text).lower()
    score = 0.0
    breakdown = {}

    # 1. Keyword hoaks langsung (max 40pt)
    hoax_hits = sum(1 for kw in HOAX_KEYWORDS if kw.lower() in full_text)
    kw_score  = min(hoax_hits * 8, 40)
    breakdown["keyword_hoaks"] = round(kw_score, 1)
    score += kw_score

    # 2. Pola bahasa manipulatif (max 30pt)
    manip_hits = sum(1 for p in MANIPULATIVE_PATTERNS
                     if re.search(p, full_text, re.IGNORECASE))
    manip_score = min(manip_hits * 10, 30)
    breakdown["pola_manipulatif"] = round(manip_score, 1)
    score += manip_score

    # 3. Klaim tidak terverifikasi (max 15pt)
    unverif_hits = sum(1 for p in UNVERIFIED_PATTERNS
                       if re.search(p, full_text, re.IGNORECASE))
    unverif_score = min(unverif_hits * 7, 15)
    breakdown["klaim_tidak_terverifikasi"] = round(unverif_score, 1)
    score += unverif_score

    # 4. Tanda seru & caps berlebihan (max 15pt)
    exclaim = len(re.findall(r'!{2,}', full_text))
    caps    = len(re.findall(r'[A-Z]{4,}', title))
    punct_score = min((exclaim * 3 + caps * 2), 15)
    breakdown["sensasional"] = round(punct_score, 1)
    score += punct_score

    total = round(min(score, 100), 1)
    return {
        "total":     total,
        "level":     get_threat_level(total),
        "breakdown": breakdown,
    }


# ═════════════════════════════════════════════════════════════════════════════
# HATE SPEECH CLASSIFIER
# ═════════════════════════════════════════════════════════════════════════════

SARA_PATTERNS = [
    r'\b(suku|ras|agama|etnis)\b.{0,20}\b(rendah|hina|kotor|jahat)\b',
    r'\b(kafir|murtad|penghujat)\b',
    r'\b(pribumi|pendatang)\b.{0,20}\b(usir|terusir|keluar)\b',
    r'\b(dasar|bangsat)\s+(cina|yahudi|kristen|islam|hindu|buddha)\b',
]

VIOLENCE_PATTERNS = [
    r'\b(bunuh|habisi|basmi|ganyang|hancurkan)\b',
    r'\b(angkat senjata|perang|jihad)\b.{0,30}\b(lawan|melawan|terhadap)\b',
    r'\b(darah|berdarah)\b.{0,20}\b(revolusi|perlawanan)\b',
]

def classify_hate_speech(text: str) -> dict:
    """
    Deteksi ujaran kebencian: SARA, kekerasan, dehumanisasi.
    Return: score 0-100, kategori, dan flag yang terdeteksi.
    """
    text_lower = text.lower()
    flags = []
    score = 0.0

    # Keyword hate speech langsung
    hate_hits = [(kw, kw in text_lower) for kw in HATE_KEYWORDS]
    found_hate = [kw for kw, found in hate_hits if found]
    score += min(len(found_hate) * 15, 45)
    if found_hate:
        flags.extend(found_hate[:3])

    # Pola SARA
    sara_hits = [p for p in SARA_PATTERNS
                 if re.search(p, text_lower, re.IGNORECASE)]
    score += min(len(sara_hits) * 20, 35)
    if sara_hits:
        flags.append("pola_SARA")

    # Pola kekerasan
    viol_hits = [p for p in VIOLENCE_PATTERNS
                 if re.search(p, text_lower, re.IGNORECASE)]
    score += min(len(viol_hits) * 20, 20)
    if viol_hits:
        flags.append("ajakan_kekerasan")

    total = round(min(score, 100), 1)
    return {
        "total":    total,
        "level":    get_threat_level(total),
        "flags":    flags[:5],
        "is_hate":  total >= 40,
    }


# ═════════════════════════════════════════════════════════════════════════════
# PROVOKASI DETECTOR
# ═════════════════════════════════════════════════════════════════════════════

def detect_provokasi(text: str) -> dict:
    """Deteksi narasi provokatif yang mendorong ketidakstabilan."""
    text_lower = text.lower()
    hits = [kw for kw in PROVOKASI_KEYWORDS if kw in text_lower]
    score = min(len(hits) * 12, 100)
    return {
        "total":       round(score, 1),
        "level":       get_threat_level(score),
        "keywords":    hits[:5],
        "is_provokatif": score >= 40,
    }


# ═════════════════════════════════════════════════════════════════════════════
# SENTIMENT ANALYSIS
# ═════════════════════════════════════════════════════════════════════════════

# Kamus sentimen Bahasa Indonesia sederhana
POSITIVE_ID = {"bagus","baik","benar","positif","mendukung","setuju","maju",
               "sukses","berhasil","aman","damai","sejahtera","bersatu"}
NEGATIVE_ID = {"buruk","jahat","salah","negatif","menolak","gagal","mundur",
               "bahaya","ancaman","rusak","hancur","korup","curang","bohong",
               "palsu","tipu","fitnah","hasut","provokasi","sesat"}

def analyze_sentiment(text: str) -> float:
    """
    Analisis sentimen -1.0 (sangat negatif) hingga 1.0 (sangat positif).
    Pakai TextBlob kalau tersedia, fallback ke kamus Indonesia.
    """
    if TEXTBLOB_OK and text.strip():
        try:
            blob_score = TextBlob(text).sentiment.polarity
            if blob_score != 0.0:
                return round(blob_score, 4)
        except Exception:
            pass

    # Fallback: kamus Indonesia
    words = set(re.findall(r'[a-zA-Z]+', text.lower()))
    pos   = len(words & POSITIVE_ID)
    neg   = len(words & NEGATIVE_ID)
    total = pos + neg
    if total == 0:
        return 0.0
    return round((pos - neg) / total, 4)


# ═════════════════════════════════════════════════════════════════════════════
# NARRATIVE CLUSTERING
# ═════════════════════════════════════════════════════════════════════════════

STOPWORDS_ID = {
    "yang","di","ke","dan","dari","dengan","ini","itu","tidak","untuk",
    "ada","bisa","pada","juga","akan","sudah","karena","agar","saat",
    "oleh","jika","maka","atau","dalam","adalah","saja","lebih","sangat",
    "the","a","an","in","of","to","and","or","for","on","at","is","are",
}

def extract_narrative_keywords(texts: list, n: int = 8) -> list:
    """Ekstrak keyword dominan dari kumpulan teks untuk identifikasi narasi."""
    all_words = []
    for text in texts:
        words = re.findall(r'[a-zA-Z]{4,}', text.lower())
        all_words.extend([w for w in words if w not in STOPWORDS_ID])
    freq = Counter(all_words)
    return [w for w, _ in freq.most_common(n)]

def cluster_narratives(articles: list, n_clusters: int = 5) -> list:
    """
    Kelompokkan artikel ke dalam narasi berdasarkan keyword yang dominan.
    Return: list of narrative clusters.
    """
    if not articles:
        return []

    texts = [(a.get("title","") + " " + a.get("description","")).lower()
             for a in articles]
    all_words = []
    for t in texts:
        words = re.findall(r'[a-zA-Z]{4,}', t)
        all_words.extend([w for w in words if w not in STOPWORDS_ID])

    freq      = Counter(all_words)
    top_seeds = [w for w, _ in freq.most_common(n_clusters * 5)]

    clusters, used_seeds = [], set()
    for seed in top_seeds:
        if seed in used_seeds or len(clusters) >= n_clusters:
            continue
        member_ids = [i for i, t in enumerate(texts)
                      if re.search(r'\b' + re.escape(seed) + r'\b', t)]
        if len(member_ids) < 2:
            continue
        member_texts = [texts[i] for i in member_ids]
        keywords     = extract_narrative_keywords(member_texts, n=6)
        used_seeds.update(keywords[:2])
        clusters.append({
            "id":         len(clusters) + 1,
            "seed":       seed,
            "label":      seed.title(),
            "keywords":   keywords,
            "member_ids": member_ids,
            "count":      len(member_ids),
        })

    return clusters


# ═════════════════════════════════════════════════════════════════════════════
# SPREAD RATE CALCULATOR
# ═════════════════════════════════════════════════════════════════════════════

def compute_spread_rate(articles: list) -> dict:
    """
    Hitung kecepatan penyebaran narasi berdasarkan volume artikel per waktu.
    Return: spread score, velocity, dan peak time.
    """
    import pandas as pd
    if not articles:
        return {"score": 0, "velocity": 0, "peak_hour": "N/A", "trend": "stable"}

    try:
        df = pd.DataFrame(articles)
        df["published_at"] = pd.to_datetime(df["published_at"], errors="coerce")
        df = df.dropna(subset=["published_at"])

        if df.empty:
            return {"score": 0, "velocity": 0, "peak_hour": "N/A", "trend": "stable"}

        # Volume per jam
        df["hour"] = df["published_at"].dt.floor("H")
        hourly    = df.groupby("hour").size()

        velocity   = float(hourly.mean())
        peak_hour  = str(hourly.idxmax().strftime("%d %b %H:00")) if not hourly.empty else "N/A"
        max_vol    = int(hourly.max())
        spread_score = min(math.log1p(max_vol) / math.log1p(50) * 100, 100)

        # Trend: naik/turun/stabil
        if len(hourly) >= 3:
            recent = hourly.iloc[-3:].mean()
            older  = hourly.iloc[:-3].mean() if len(hourly) > 3 else recent
            if recent > older * 1.2:
                trend = "rising"
            elif recent < older * 0.8:
                trend = "falling"
            else:
                trend = "stable"
        else:
            trend = "stable"

        return {
            "score":     round(spread_score, 1),
            "velocity":  round(velocity, 2),
            "peak_hour": peak_hour,
            "trend":     trend,
            "max_vol":   max_vol,
        }
    except Exception:
        return {"score": 0, "velocity": 0, "peak_hour": "N/A", "trend": "stable"}


# ═════════════════════════════════════════════════════════════════════════════
# OVERALL THREAT SCORE
# ═════════════════════════════════════════════════════════════════════════════

def compute_overall_threat(hoax: dict, hate: dict,
                           provok: dict, spread: dict) -> dict:
    """
    Gabungkan semua komponen menjadi satu overall threat score.
    Bobot: hoax 35% + hate 30% + provokasi 20% + spread 15%
    """
    total = (
        hoax["total"]   * 0.35 +
        hate["total"]   * 0.30 +
        provok["total"] * 0.20 +
        spread["score"] * 0.15
    )
    total = round(min(total, 100), 1)

    # Tentukan kategori dominan
    scores = {
        "HOAX":       hoax["total"],
        "HATE":       hate["total"],
        "PROVOKASI":  provok["total"],
    }
    dominant = max(scores, key=scores.get)
    if total < 20:
        dominant = "NORMAL"

    return {
        "total":     total,
        "level":     get_threat_level(total),
        "dominant":  dominant,
        "breakdown": {
            "hoax":      hoax["total"],
            "hate":      hate["total"],
            "provokasi": provok["total"],
            "spread":    spread["score"],
        }
    }


# ═════════════════════════════════════════════════════════════════════════════
# HELPERS
# ═════════════════════════════════════════════════════════════════════════════

def get_threat_level(score: float) -> str:
    for key, (lo, hi, label, _) in THREAT_LEVELS.items():
        if lo <= score <= hi:
            return label
    return "🟢 RENDAH"

def get_threat_color(score: float) -> str:
    for key, (lo, hi, _, color) in THREAT_LEVELS.items():
        if lo <= score <= hi:
            return color
    return "#2ECC71"

def analyze_article(article: dict) -> dict:
    """
    Analisis lengkap satu artikel — return semua skor ancaman.
    """
    title = article.get("title", "") or ""
    desc  = article.get("description", "") or ""
    text  = (title + " " + desc).strip()

    hoax   = compute_hoax_score(text, title)
    hate   = classify_hate_speech(text)
    provok = detect_provokasi(text)
    spread = {"score": 0, "velocity": 0, "peak_hour": "N/A", "trend": "stable"}
    sentiment = analyze_sentiment(text)
    overall   = compute_overall_threat(hoax, hate, provok, spread)

    return {
        "hoax_score":      hoax["total"],
        "hoax_level":      hoax["level"],
        "hoax_breakdown":  hoax["breakdown"],
        "hate_score":      hate["total"],
        "hate_level":      hate["level"],
        "hate_flags":      hate["flags"],
        "provok_score":    provok["total"],
        "provok_level":    provok["level"],
        "provok_keywords": provok["keywords"],
        "sentiment":       sentiment,
        "threat_score":    overall["total"],
        "threat_level":    overall["level"],
        "threat_dominant": overall["dominant"],
        "threat_breakdown":overall["breakdown"],
    }
