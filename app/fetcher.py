"""
THREAT INTEL — fetcher.py
Ambil data dari NewsAPI, analisis, simpan ke DB
"""
import requests
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import NEWS_API_KEY
from analyzer import analyze_article, compute_spread_rate, cluster_narratives
from database import save_articles, save_alert, save_narratives, log_spread, update_monitor_hits


def fetch_threat_data(monitor_id: int, keyword: str,
                      page_size: int = 50, language: str = "id") -> tuple:
    """
    Ambil artikel dari NewsAPI untuk keyword tertentu.
    Analisis ancaman setiap artikel.
    Return: (n_articles, n_alerts, error_msg)
    """
    if not NEWS_API_KEY or NEWS_API_KEY == "isi_api_key_kamu_di_sini":
        return 0, 0, "NEWS_API_KEY belum diisi di config.py atau Streamlit Secrets"

    # Coba bahasa Indonesia dulu, fallback ke Inggris
    articles_raw = []
    for lang in [language, "en"]:
        try:
            resp = requests.get(
                "https://newsapi.org/v2/everything",
                params={
                    "q":        keyword,
                    "pageSize": page_size,
                    "sortBy":   "publishedAt",
                    "language": lang,
                    "apiKey":   NEWS_API_KEY,
                },
                timeout=15,
            )
            data = resp.json()
            if data.get("status") == "ok":
                raw = [a for a in data.get("articles", []) if a.get("title")]
                articles_raw.extend(raw)
                if len(articles_raw) >= 10:
                    break
        except Exception as e:
            if lang == "en":
                return 0, 0, f"Koneksi gagal: {e}"

    if not articles_raw:
        return 0, 0, "Tidak ada artikel ditemukan untuk keyword ini."

    # Deduplikasi berdasarkan URL
    seen_urls  = set()
    unique_arts = []
    for art in articles_raw:
        url = art.get("url","")
        if url and url not in seen_urls:
            seen_urls.add(url)
            unique_arts.append(art)

    # Analisis setiap artikel
    processed = []
    n_alerts  = 0

    for art in unique_arts:
        title  = art.get("title","")  or ""
        desc   = art.get("description","") or ""
        source = (art.get("source") or {}).get("name","Unknown")
        url    = art.get("url","") or ""
        pub    = art.get("publishedAt","") or ""

        analysis = analyze_article({"title": title, "description": desc})

        processed.append({
            "title":           title,
            "description":     desc,
            "content":         art.get("content","") or "",
            "source":          source,
            "url":             url,
            "published_at":    pub,
            "platform":        "news",
            "sentiment":       analysis["sentiment"],
            "hoax_score":      analysis["hoax_score"],
            "hate_score":      analysis["hate_score"],
            "provok_score":    analysis["provok_score"],
            "threat_score":    analysis["threat_score"],
            "threat_dominant": analysis["threat_dominant"],
        })

        # Buat alert jika threat tinggi
        if analysis["threat_score"] >= 60:
            n_alerts += 1

    # Simpan ke DB
    n_saved = save_articles(monitor_id, processed)
    update_monitor_hits(monitor_id, n_saved)

    # Spread rate
    spread = compute_spread_rate(processed)
    log_spread(monitor_id, n_saved, spread.get("velocity", 0))

    # Narrative clustering
    clusters = cluster_narratives(processed, n_clusters=5)
    if clusters:
        save_narratives(monitor_id, clusters)

    # Simpan alerts ke DB
    if n_alerts > 0:
        high_threat = sorted(processed, key=lambda x: x["threat_score"], reverse=True)
        for art in high_threat[:n_alerts]:
            save_alert(
                monitor_id  = monitor_id,
                article_id  = 0,
                alert_type  = art["threat_dominant"],
                threat_score= art["threat_score"],
                message     = f"[{art['source']}] {art['title'][:80]}",
            )

    return n_saved, n_alerts, None
