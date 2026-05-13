"""
THREAT INTEL Dashboard v1.0
Sistem Deteksi Ancaman &amp; Disinformasi &#8212; Ruang Digital Indonesia
"""
import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import networkx as nx
import json, re, math, os, sys
from datetime import datetime
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (THREAT_LEVELS, THREAT_CATEGORIES, PLATFORMS,
                    DEFAULT_MONITOR_KEYWORDS)
from analyzer import (get_threat_color, get_threat_level,
                      analyze_article, cluster_narratives, compute_spread_rate)
from database import (ensure_db, get_monitors, add_monitor, delete_monitor,
                      load_articles, load_all_articles, load_alerts,
                      load_narratives, load_spread_log, get_global_stats,
                      count_unread_alerts, mark_alerts_read)
from fetcher import fetch_threat_data

# ── Init DB ───────────────────────────────────────────────────────────────────
ensure_db()

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="THREAT INTEL",
    page_icon="⚠",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── CSS ───────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@300;400;500;700&family=DM+Mono:wght@400;500&display=swap');

html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
#MainMenu, footer { visibility: hidden; }
.block-container { padding-top: 1.2rem; padding-bottom: 1rem; }

.threat-header {
    background: linear-gradient(135deg, #0d0a0a 0%, #1a0a0a 50%, #2a1010 100%);
    border: 1px solid #3d1515;
    border-radius: 12px;
    padding: 1.4rem 2rem;
    margin-bottom: 1.2rem;
    position: relative;
    overflow: hidden;
}
.threat-header::before {
    content: '';
    position: absolute; top:0; left:0; right:0; bottom:0;
    background: repeating-linear-gradient(
        0deg, transparent, transparent 2px,
        rgba(231,76,60,0.03) 2px, rgba(231,76,60,0.03) 4px
    );
}
.threat-title {
    font-family:'DM Mono',monospace; font-size:1.5rem;
    font-weight:500; color:#E74C3C; letter-spacing:.08em; margin:0;
}
.threat-sub {
    font-family:'DM Mono',monospace; font-size:.72rem;
    color:rgba(231,76,60,.5); letter-spacing:.12em;
    margin-top:4px; text-transform:uppercase;
}
.threat-badge {
    display:inline-block; font-family:'DM Mono',monospace; font-size:.65rem;
    background:rgba(231,76,60,.1); border:1px solid rgba(231,76,60,.3);
    color:#E74C3C; border-radius:4px; padding:2px 8px;
    margin-right:6px; margin-top:8px; letter-spacing:.06em;
}
.threat-badge.green { background:rgba(46,204,113,.1); border-color:rgba(46,204,113,.3); color:#2ECC71; }
.threat-badge.yellow{ background:rgba(243,156,18,.1); border-color:rgba(243,156,18,.3); color:#F39C12; }

.metric-card {
    background:#1a0a0a; border:1px solid #3d1515;
    border-radius:10px; padding:1rem 1.2rem;
    text-align:center; position:relative; overflow:hidden;
}
.metric-card::after { content:''; position:absolute; bottom:0; left:0; right:0; height:2px; }
.metric-card.red::after    { background:#E74C3C; }
.metric-card.orange::after { background:#E67E22; }
.metric-card.yellow::after { background:#F39C12; }
.metric-card.green::after  { background:#2ECC71; }
.metric-card.blue::after   { background:#4FC3F7; }
.metric-num   { font-family:'DM Mono',monospace; font-size:1.9rem; font-weight:500; line-height:1.1; }
.metric-label { font-size:.72rem; color:rgba(255,255,255,.4); margin-top:4px; letter-spacing:.06em; text-transform:uppercase; }

.section-title {
    font-family:'DM Mono',monospace; font-size:.8rem; font-weight:500;
    color:#E74C3C; letter-spacing:.12em; text-transform:uppercase;
    padding-bottom:6px; border-bottom:1px solid #3d1515;
    margin:1.2rem 0 .8rem;
}
.intel-box {
    background:#0d0505; border:1px solid #3d1515; border-radius:8px;
    padding:.9rem 1.1rem; margin-bottom:.6rem;
    font-size:.84rem; color:rgba(255,255,255,.8); line-height:1.6;
}
.intel-box.critical { border-color:rgba(231,76,60,.6); background:rgba(231,76,60,.07); }
.intel-box.high     { border-color:rgba(230,126,34,.5); background:rgba(230,126,34,.05); }
.intel-box.medium   { border-color:rgba(243,156,18,.4); background:rgba(243,156,18,.05); }
.intel-box.low      { border-color:rgba(46,204,113,.3); background:rgba(46,204,113,.04); }

.alert-item {
    display:flex; align-items:flex-start; gap:10px;
    background:#0d0505; border:1px solid #3d1515; border-radius:8px;
    padding:.7rem 1rem; margin-bottom:6px;
}
.alert-dot  { width:8px; height:8px; border-radius:50%; flex-shrink:0; margin-top:4px; }
.alert-text { font-size:.82rem; color:rgba(255,255,255,.8); line-height:1.5; }
.alert-meta { font-size:.7rem; color:rgba(255,255,255,.35); font-family:'DM Mono',monospace; margin-top:2px; }

.keyword-tag {
    display:inline-block; font-family:'DM Mono',monospace; font-size:.68rem;
    padding:2px 8px; border-radius:3px; margin:2px;
    background:rgba(231,76,60,.12); border:1px solid rgba(231,76,60,.3); color:#E74C3C;
}
.narrative-card {
    background:#0d0505; border:1px solid #3d1515; border-radius:8px;
    padding:.8rem 1rem; margin-bottom:8px;
}

.report-box {
    background:#050000; border:1px solid #3d1515; border-radius:8px;
    padding:1.2rem; font-family:'DM Mono',monospace; font-size:.75rem;
    color:rgba(255,255,255,.75); line-height:1.8; white-space:pre-wrap;
    max-height:500px; overflow-y:auto;
}

section[data-testid="stSidebar"] { background:#080202; }
section[data-testid="stSidebar"] * { color:rgba(255,255,255,.8) !important; }
section[data-testid="stSidebar"] hr { border-color:#3d1515 !important; }

.stTabs [data-baseweb="tab-list"] { background:transparent; border-bottom:1px solid #3d1515; gap:4px; }
.stTabs [data-baseweb="tab"] {
    font-family:'DM Mono',monospace; font-size:.75rem; letter-spacing:.08em;
    padding:8px 16px; border-radius:6px 6px 0 0;
    color:rgba(255,255,255,.4) !important; background:transparent; border:none;
}
.stTabs [aria-selected="true"] {
    background:rgba(231,76,60,.1) !important;
    color:#E74C3C !important; border-bottom:2px solid #E74C3C !important;
}
div[data-testid="stButton"] button {
    background:rgba(231,76,60,.1) !important; color:#E74C3C !important;
    border:1px solid rgba(231,76,60,.3) !important; border-radius:6px !important;
    font-family:'DM Mono',monospace !important; font-size:.78rem !important;
}
div[data-testid="stButton"] button:hover { background:rgba(231,76,60,.2) !important; }
::-webkit-scrollbar { width:4px; height:4px; }
::-webkit-scrollbar-track { background:#080202; }
::-webkit-scrollbar-thumb { background:#3d1515; border-radius:4px; }
</style>
""", unsafe_allow_html=True)

# ── Plotly theme ──────────────────────────────────────────────────────────────
PLOT = dict(
    plot_bgcolor="#080202", paper_bgcolor="#0d0505",
    font=dict(family="DM Sans", color="rgba(255,255,255,0.7)", size=11),
    margin=dict(l=10, r=10, t=36, b=10),
    xaxis=dict(showgrid=True, gridcolor="#3d1515", showline=False,
               tickfont=dict(color="rgba(255,255,255,0.4)")),
    yaxis=dict(showgrid=True, gridcolor="#3d1515", showline=False,
               tickfont=dict(color="rgba(255,255,255,0.4)")),
)

# ── Cache helpers ─────────────────────────────────────────────────────────────
@st.cache_data(ttl=30)
def cached_monitors():        return get_monitors()
@st.cache_data(ttl=30)
def cached_articles(mid):     return load_articles(mid)
@st.cache_data(ttl=30)
def cached_all_articles():    return load_all_articles()
@st.cache_data(ttl=30)
def cached_alerts(n=50):      return load_alerts(n)
@st.cache_data(ttl=30)
def cached_narratives(mid):   return load_narratives(mid)
@st.cache_data(ttl=30)
def cached_spread(mid):       return load_spread_log(mid)
@st.cache_data(ttl=30)
def cached_stats():           return get_global_stats()

def clear_cache():
    cached_monitors.clear(); cached_articles.clear()
    cached_all_articles.clear(); cached_alerts.clear()
    cached_narratives.clear(); cached_spread.clear()
    cached_stats.clear()

def hex_rgb(h):
    h = h.lstrip("#")
    return ",".join(str(int(h[i:i+2],16)) for i in (0,2,4))


# ═════════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ═════════════════════════════════════════════════════════════════════════════
with st.sidebar:
    st.markdown("""
    <div style="padding:.8rem 0 .4rem">
        <div style="font-family:'DM Mono',monospace;font-size:1rem;font-weight:500;color:#E74C3C;letter-spacing:.1em">
            ⚠ THREAT INTEL
        </div>
        <div style="font-family:'DM Mono',monospace;font-size:.65rem;color:rgba(231,76,60,.4);
                    letter-spacing:.12em;text-transform:uppercase;margin-top:2px">
            Threat & Disinformation Detection v1.0
        </div>
    </div>
    """, unsafe_allow_html=True)
    st.divider()

    # ── Tambah keyword monitor ────────────────────────────────────────────────
    st.markdown(
        '<div style="font-family:DM Mono;font-size:.65rem;color:rgba(231,76,60,.5);'
        'letter-spacing:.1em;text-transform:uppercase;margin-bottom:6px">◈ MONITOR KEYWORD</div>',
        unsafe_allow_html=True
    )
    new_kw = st.text_input(
        "keyword", placeholder="mis. hoaks vaksin, pemilu curang...",
        label_visibility="collapsed", key="new_kw_input"
    )
    col_add, col_n = st.columns([2,1])
    with col_add:
        add_btn = st.button("⬇ Mulai Monitor", use_container_width=True)
    with col_n:
        n_art = st.selectbox("", [20,50,100], label_visibility="collapsed")

    if add_btn:
        if not new_kw.strip():
            st.warning("Masukkan keyword dulu.")
        else:
            with st.spinner(f"Mengambil data untuk: {new_kw}..."):
                mid = add_monitor(new_kw.strip())
                n_saved, n_alerts, err = fetch_threat_data(mid, new_kw.strip(), n_art)
            if err:
                st.error(f"❌ {err}")
                delete_monitor(mid)
            else:
                clear_cache()
                st.success(f"✅ {n_saved} artikel · {n_alerts} alert!")
                st.rerun()

    st.divider()

    # ── Pilih monitor aktif ───────────────────────────────────────────────────
    df_monitors = cached_monitors()
    monitor_id   = None
    monitor_kw   = None

    if df_monitors.empty:
        st.info("Belum ada keyword yang dimonitor. Tambah di atas.")
    else:
        st.markdown(
            '<div style="font-family:DM Mono;font-size:.65rem;color:rgba(231,76,60,.5);'
            'letter-spacing:.1em;text-transform:uppercase;margin-bottom:4px">KEYWORD AKTIF</div>',
            unsafe_allow_html=True
        )
        opts = {f"{r['keyword']} (#{r['id']})": r['id']
                for _, r in df_monitors.iterrows()}
        sel  = st.selectbox("Monitor", list(opts.keys()), label_visibility="collapsed")
        monitor_id = opts[sel]
        monitor_kw = sel.split(" (#")[0]

        col_del, col_ref = st.columns(2)
        with col_del:
            if st.button("🗑 Hapus", use_container_width=True):
                delete_monitor(monitor_id)
                clear_cache()
                st.success("Dihapus.")
                st.rerun()
        with col_ref:
            if st.button("🔄 Update", use_container_width=True):
                with st.spinner("Mengambil data terbaru..."):
                    n_s, n_a, err = fetch_threat_data(monitor_id, monitor_kw, 50)
                if err:
                    st.error(f"❌ {err}")
                else:
                    clear_cache()
                    st.success(f"✅ {n_s} artikel baru!")
                    st.rerun()

    st.divider()

    # ── Quick stats ───────────────────────────────────────────────────────────
    stats = cached_stats()
    unread = count_unread_alerts()
    st.markdown(f"""
    <div style="font-family:'DM Mono',monospace;font-size:.65rem;color:rgba(231,76,60,.5);
                letter-spacing:.1em;text-transform:uppercase;margin-bottom:8px">SYSTEM STATUS</div>
    <div style="background:#0d0505;border:1px solid #3d1515;border-radius:8px;padding:.8rem">
        <div style="color:rgba(255,255,255,.4);font-size:.7rem;margin-bottom:2px">Total ancaman terdeteksi</div>
        <div style="font-family:'DM Mono',monospace;font-size:1.6rem;color:#E74C3C;font-weight:500">
            {stats['high_threat']}<span style="font-size:.9rem;color:rgba(231,76,60,.4)"> / {stats['total']}</span>
        </div>
    </div>
    <div style="margin-top:8px;font-family:'DM Mono',monospace;font-size:.7rem;
                color:rgba(255,255,255,.4);line-height:2">
        HOAKS &nbsp;&nbsp;&nbsp;&nbsp;: {stats['hoax_count']}<br>
        HATE SPEECH : {stats['hate_count']}<br>
        AVG THREAT &nbsp;: {stats['avg_threat']}/100<br>
        ALERT BARU &nbsp;: <span style="color:#E74C3C">{unread}</span>
    </div>
    """, unsafe_allow_html=True)

    st.divider()
    st.markdown("""
    <div style="font-family:'DM Mono',monospace;font-size:.65rem;
                color:rgba(231,76,60,.2);line-height:2;letter-spacing:.06em">
        THREAT INTEL v1.0<br>
        DATA: NewsAPI (Public)<br>
        NLP: Rule-based ID/EN<br>
        CLASSIFICATION: TERBUKA
    </div>
    """, unsafe_allow_html=True)


# ── HEADER ────────────────────────────────────────────────────────────────────
now_str = datetime.now().strftime("%d %b %Y %H:%M")
unread  = count_unread_alerts()
alert_badge = f'<span class="threat-badge">⚠ {unread} ALERT BARU</span>' if unread > 0 else ""

_header_html = (
    "<div class=\"threat-header\">"
    "<div style=\"display:flex;justify-content:space-between;align-items:flex-start\">"
    "<div>"
    "<div class=\"threat-title\">&#9888; THREAT INTELLIGENCE DASHBOARD</div>"
    "<div class=\"threat-sub\">Sistem Deteksi Ancaman &amp; Disinformasi &#8212; Ruang Digital Indonesia</div>"
    "<div style=\"margin-top:8px\">"
    "<span class=\"threat-badge\">AKTIF</span>"
    "<span class=\"threat-badge yellow\">MONITORING</span>"
    + (f"<span class=\"threat-badge\">&#9888; {unread} ALERT BARU</span>" if unread > 0 else "")
    + "</div></div>"
    f"<div style=\"font-family:'DM Mono',monospace;font-size:.72rem;"
    f"color:rgba(231,76,60,.5);text-align:right\">"
    f"{now_str}<br>"
    f"<span style=\"color:rgba(231,76,60,.25)\">SYSTEM: ONLINE</span>"
    "</div></div></div>"
)
st.markdown(_header_html, unsafe_allow_html=True)

if not monitor_id:
    st.info("👆 Tambahkan keyword monitoring di sidebar untuk memulai.")
    st.stop()

# ── Load data ─────────────────────────────────────────────────────────────────
df_art  = cached_articles(monitor_id)
df_narr = cached_narratives(monitor_id)
df_sprd = cached_spread(monitor_id)
df_alrt = cached_alerts(50)

if df_art.empty:
    st.warning(f"Tidak ada data untuk keyword **{monitor_kw}**. Coba update.")
    st.stop()

# ── Hitung metrik ─────────────────────────────────────────────────────────────
n         = len(df_art)
n_high    = int((df_art["threat_score"] >= 60).sum())
n_hoax    = int((df_art["hoax_score"]   >= 50).sum())
n_hate    = int((df_art["hate_score"]   >= 40).sum())
n_provok  = int((df_art["provok_score"] >= 40).sum())
avg_thr   = float(df_art["threat_score"].mean())
spread    = compute_spread_rate(df_art.to_dict("records"))

# ── TABS ──────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "⚠ OVERVIEW",
    "🔥 THREAT FEED",
    "📊 ANALISIS",
    "🕸 NARRATIVE WEB",
    "📡 SPREAD TRACKER",
    "📋 LAPORAN",
])


# ══════════════════════════════════════════════════════════════════════════════
# TAB 1 — OVERVIEW
# ══════════════════════════════════════════════════════════════════════════════
with tab1:
    c1,c2,c3,c4,c5 = st.columns(5)
    metrics = [
        (c1, str(n),      "TOTAL KONTEN",    "#4FC3F7", "blue"),
        (c2, str(n_high), "ANCAMAN TINGGI",  "#E74C3C", "red"),
        (c3, str(n_hoax), "HOAKS TERDETEKSI","#E67E22", "orange"),
        (c4, str(n_hate), "HATE SPEECH",     "#F39C12", "yellow"),
        (c5, f"{avg_thr:.0f}", "AVG THREAT SCORE",
             get_threat_color(avg_thr),
             "red" if avg_thr>=60 else "yellow" if avg_thr>=40 else "green"),
    ]
    for col, val, lbl, color, cc in metrics:
        with col:
            st.markdown(f"""
            <div class="metric-card {cc}">
                <div class="metric-num" style="color:{color}">{val}</div>
                <div class="metric-label">{lbl}</div>
            </div>""", unsafe_allow_html=True)

    st.markdown('<hr style="border-color:#3d1515;margin:.8rem 0">', unsafe_allow_html=True)

    col_gauge, col_dist, col_feed = st.columns([1,1,2])

    with col_gauge:
        st.markdown('<div class="section-title">THREAT LEVEL</div>', unsafe_allow_html=True)
        tc = get_threat_color(avg_thr)
        tl = get_threat_level(avg_thr)
        fig_g = go.Figure(go.Indicator(
            mode="gauge+number", value=avg_thr,
            gauge=dict(
                axis=dict(range=[0,100], tickfont=dict(color="rgba(255,255,255,0.3)", size=9)),
                bar=dict(color=tc, thickness=0.3),
                bgcolor="#080202", bordercolor="#3d1515",
                steps=[
                    dict(range=[0,40],   color="rgba(46,204,113,0.06)"),
                    dict(range=[40,60],  color="rgba(243,156,18,0.06)"),
                    dict(range=[60,80],  color="rgba(230,126,34,0.06)"),
                    dict(range=[80,100], color="rgba(231,76,60,0.08)"),
                ],
                threshold=dict(line=dict(color=tc,width=2), thickness=.75, value=avg_thr),
            ),
            number=dict(font=dict(color=tc, size=34, family="DM Mono"), suffix="/100"),
            title=dict(text=tl, font=dict(color=tc, size=12, family="DM Mono")),
        ))
        fig_g.update_layout(**{k:v for k,v in PLOT.items() if k not in ["xaxis","yaxis"]}, height=220)
        st.plotly_chart(fig_g, use_container_width=True)

        # Breakdown
        for lbl2, val2, mx2, color2 in [
            ("Hoax",      float(df_art["hoax_score"].mean()),   100, "#E74C3C"),
            ("Hate",      float(df_art["hate_score"].mean()),   100, "#E67E22"),
            ("Provokasi", float(df_art["provok_score"].mean()), 100, "#F39C12"),
        ]:
            pct = val2 / mx2 * 100
            st.markdown(f"""
            <div style="font-family:'DM Mono',monospace;font-size:.68rem;
                        color:rgba(255,255,255,.5);margin-bottom:6px">
                {lbl2:<12} {val2:5.1f}/100
                <div style="background:#3d1515;border-radius:3px;height:4px;margin-top:2px">
                    <div style="background:{color2};height:4px;border-radius:3px;width:{pct:.1f}%"></div>
                </div>
            </div>""", unsafe_allow_html=True)

    with col_dist:
        st.markdown('<div class="section-title">DISTRIBUSI ANCAMAN</div>', unsafe_allow_html=True)
        dom_counts = df_art["threat_dominant"].value_counts()
        colors_pie = [THREAT_CATEGORIES.get(k,{}).get("color","#888") for k in dom_counts.index]
        fig_pie = go.Figure(go.Pie(
            labels=[THREAT_CATEGORIES.get(k,{}).get("label",k) for k in dom_counts.index],
            values=dom_counts.values,
            marker_colors=colors_pie,
            hole=0.55,
            textfont=dict(size=10, family="DM Mono"),
            hovertemplate="%{label}: %{value} (%{percent})<extra></extra>",
        ))
        fig_pie.update_layout(
            **{k:v for k,v in PLOT.items() if k not in ["xaxis","yaxis"]},
            height=260,
            showlegend=True,
            legend=dict(font=dict(color="rgba(255,255,255,0.5)", size=9),
                        orientation="h", y=-0.15),
            annotations=[dict(text=f"<b>{n}</b><br>Konten",
                              x=0.5,y=0.5,font_size=13,
                              font_color="#E74C3C",showarrow=False)],
        )
        st.plotly_chart(fig_pie, use_container_width=True)

        # Spread info
        trend_color = "#E74C3C" if spread["trend"]=="rising" else \
                      "#2ECC71" if spread["trend"]=="falling" else "#F39C12"
        trend_icon  = "↑" if spread["trend"]=="rising" else \
                      "↓" if spread["trend"]=="falling" else "→"
        st.markdown(f"""
        <div style="background:#0d0505;border:1px solid #3d1515;border-radius:8px;padding:.7rem 1rem">
            <div style="font-family:'DM Mono',monospace;font-size:.65rem;
                        color:rgba(231,76,60,.4);letter-spacing:.1em;margin-bottom:4px">SPREAD RATE</div>
            <div style="font-family:'DM Mono',monospace;font-size:1.2rem;color:{trend_color}">
                {trend_icon} {spread.get('score',0):.0f}/100
            </div>
            <div style="font-size:.72rem;color:rgba(255,255,255,.35);margin-top:2px">
                Peak: {spread.get('peak_hour','N/A')}
            </div>
        </div>""", unsafe_allow_html=True)

    with col_feed:
        st.markdown('<div class="section-title">KONTEN ANCAMAN TERBARU</div>', unsafe_allow_html=True)
        high_arts = df_art[df_art["threat_score"] >= 40].head(6)
        if high_arts.empty:
            st.markdown('<div class="intel-box low">Tidak ada ancaman signifikan terdeteksi.</div>',
                        unsafe_allow_html=True)
        else:
            for _, row in high_arts.iterrows():
                sc    = row["threat_score"]
                color = get_threat_color(sc)
                lvl   = get_threat_level(sc)
                cat   = THREAT_CATEGORIES.get(row["threat_dominant"], {})
                pub   = row["published_at"].strftime("%d %b %H:%M") \
                        if pd.notna(row["published_at"]) else ""
                ttl   = str(row["title"])[:90] + ("..." if len(str(row["title"]))>90 else "")
                box_cls = "critical" if sc>=80 else "high" if sc>=60 else "medium"
                st.markdown(f"""
                <div class="intel-box {box_cls}">
                    <div style="font-weight:500;margin-bottom:3px">{ttl}</div>
                    <div style="font-family:'DM Mono',monospace;font-size:.7rem;
                                color:rgba(255,255,255,.35)">
                        [{row['source']}] · {pub} ·
                        <span style="color:{color}">{lvl} {sc:.0f}/100</span> ·
                        {cat.get('label','Unknown')}
                    </div>
                </div>""", unsafe_allow_html=True)

    # Timeline
    st.markdown('<div class="section-title">TIMELINE ANCAMAN</div>', unsafe_allow_html=True)
    df_ts = df_art.dropna(subset=["published_at"]).copy()
    if not df_ts.empty:
        df_ts["date"] = df_ts["published_at"].dt.date
        tl = df_ts.groupby("date").agg(
            count=("id","count"),
            avg_threat=("threat_score","mean"),
            avg_hoax=("hoax_score","mean"),
        ).reset_index()

        fig_tl = make_subplots(specs=[[{"secondary_y":True}]])
        fig_tl.add_trace(go.Bar(
            x=tl["date"], y=tl["count"], name="Jumlah Konten",
            marker_color="#E74C3C", marker_opacity=0.6,
            hovertemplate="%{x}<br>Konten: %{y}<extra></extra>",
        ), secondary_y=False)
        fig_tl.add_trace(go.Scatter(
            x=tl["date"], y=tl["avg_threat"], name="Avg Threat",
            line=dict(color="#F39C12", width=2), mode="lines+markers", marker=dict(size=6),
            hovertemplate="%{x}<br>Threat: %{y:.1f}<extra></extra>",
        ), secondary_y=True)
        fig_tl.update_layout(**PLOT, height=220,
            title=dict(text="Volume Konten & Rata-rata Threat Score",
                       font=dict(size=12, color="rgba(255,255,255,0.5)"), x=0),
            legend=dict(orientation="h", y=-0.25,
                        font=dict(color="rgba(255,255,255,0.4)", size=10)),
            hovermode="x unified",
        )
        st.plotly_chart(fig_tl, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 2 — THREAT FEED
# ══════════════════════════════════════════════════════════════════════════════
with tab2:
    st.markdown('<div class="section-title">LIVE THREAT FEED</div>', unsafe_allow_html=True)

    col_f1, col_f2, col_f3 = st.columns(3)
    with col_f1:
        filter_type = st.selectbox("Filter tipe", ["Semua","Hoaks","Hate Speech","Provokasi","Kritis"],
                                   label_visibility="collapsed")
    with col_f2:
        filter_score = st.slider("Min threat score", 0, 100, 0)
    with col_f3:
        sort_by = st.selectbox("Urutkan", ["Threat Score","Hoax Score","Hate Score","Terbaru"],
                               label_visibility="collapsed")

    df_feed = df_art.copy()

    if filter_type == "Hoaks":
        df_feed = df_feed[df_feed["hoax_score"] >= 40]
    elif filter_type == "Hate Speech":
        df_feed = df_feed[df_feed["hate_score"] >= 40]
    elif filter_type == "Provokasi":
        df_feed = df_feed[df_feed["provok_score"] >= 40]
    elif filter_type == "Kritis":
        df_feed = df_feed[df_feed["threat_score"] >= 80]

    df_feed = df_feed[df_feed["threat_score"] >= filter_score]

    sort_map = {
        "Threat Score": "threat_score",
        "Hoax Score":   "hoax_score",
        "Hate Score":   "hate_score",
        "Terbaru":      "published_at",
    }
    df_feed = df_feed.sort_values(sort_map[sort_by], ascending=False)

    st.markdown(f'<div style="font-family:DM Mono;font-size:.7rem;color:rgba(255,255,255,.3);margin-bottom:8px">'
                f'{len(df_feed)} konten ditemukan</div>', unsafe_allow_html=True)

    for _, row in df_feed.head(30).iterrows():
        sc    = row["threat_score"]
        color = get_threat_color(sc)
        lvl   = get_threat_level(sc)
        pub   = row["published_at"].strftime("%d %b %Y %H:%M") \
                if pd.notna(row["published_at"]) else "N/A"
        url   = row.get("url","") or "#"
        box_cls = "critical" if sc>=80 else "high" if sc>=60 else "medium" if sc>=40 else "low"

        st.markdown(f"""
        <div class="intel-box {box_cls}">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
                <div style="font-weight:500;font-size:.85rem;flex:1">{row['title']}</div>
                <div style="font-family:'DM Mono',monospace;font-size:.75rem;
                            color:{color};white-space:nowrap;font-weight:500">{sc:.0f}/100</div>
            </div>
            <div style="font-size:.78rem;color:rgba(255,255,255,.5);margin-top:4px">
                {row.get('description','')[:120] if row.get('description') else ''}...
            </div>
            <div style="font-family:'DM Mono',monospace;font-size:.68rem;
                        color:rgba(255,255,255,.3);margin-top:6px;display:flex;gap:12px;flex-wrap:wrap">
                <span>[{row['source']}]</span>
                <span>{pub}</span>
                <span style="color:{color}">{lvl}</span>
                <span>HOAX:{row['hoax_score']:.0f}</span>
                <span>HATE:{row['hate_score']:.0f}</span>
                <span>PROVOK:{row['provok_score']:.0f}</span>
                <a href="{url}" target="_blank"
                   style="color:rgba(231,76,60,.5);text-decoration:none">↗ SOURCE</a>
            </div>
        </div>""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 3 — ANALISIS
# ══════════════════════════════════════════════════════════════════════════════
with tab3:
    st.markdown('<div class="section-title">ANALISIS KOMPONEN ANCAMAN</div>', unsafe_allow_html=True)

    c1, c2 = st.columns(2)

    with c1:
        # Scatter: hoax vs hate
        fig_sc = go.Figure(go.Scatter(
            x=df_art["hoax_score"], y=df_art["hate_score"],
            mode="markers",
            marker=dict(
                color=df_art["threat_score"],
                colorscale=[[0,"#2ECC71"],[0.4,"#F39C12"],[0.7,"#E67E22"],[1,"#E74C3C"]],
                size=8, opacity=0.7,
                colorbar=dict(title="Threat", thickness=10,
                              tickfont=dict(color="rgba(255,255,255,0.4)", size=9)),
                showscale=True,
            ),
            hovertemplate="Hoax: %{x:.1f}<br>Hate: %{y:.1f}<extra></extra>",
        ))
        fig_sc.update_layout(**PLOT, height=280,
            title=dict(text="Hoax Score vs Hate Speech Score",
                       font=dict(size=12, color="rgba(255,255,255,0.5)"), x=0),
        )
        fig_sc.update_xaxes(title_text="Hoax Score",
                            title_font=dict(color="rgba(255,255,255,0.3)"))
        fig_sc.update_yaxes(title_text="Hate Score",
                            title_font=dict(color="rgba(255,255,255,0.3)"))
        st.plotly_chart(fig_sc, use_container_width=True)

    with c2:
        # Bar: sumber teratas
        src_threat = df_art.groupby("source").agg(
            avg_threat=("threat_score","mean"),
            count=("id","count")
        ).sort_values("avg_threat", ascending=False).head(10).reset_index()

        colors_src = [get_threat_color(s) for s in src_threat["avg_threat"]]
        fig_src = go.Figure(go.Bar(
            x=src_threat["avg_threat"], y=src_threat["source"],
            orientation="h", marker_color=colors_src, marker_opacity=0.8,
            text=[f"{v:.0f} ({c}art)" for v,c in
                  zip(src_threat["avg_threat"],src_threat["count"])],
            textfont=dict(size=10, color="rgba(255,255,255,0.6)"),
            textposition="outside",
            hovertemplate="%{y}<br>Threat: %{x:.1f}<extra></extra>",
        ))
        fig_src.update_layout(**PLOT, height=280,
            title=dict(text="Sumber dengan Ancaman Tertinggi",
                       font=dict(size=12, color="rgba(255,255,255,0.5)"), x=0),
        )
        st.plotly_chart(fig_src, use_container_width=True)

    # Heatmap: threat per hari per kategori
    st.markdown('<div class="section-title">HEATMAP ANCAMAN PER HARI</div>', unsafe_allow_html=True)
    df_hm = df_art.dropna(subset=["published_at"]).copy()
    if not df_hm.empty:
        df_hm["date"]  = df_hm["published_at"].dt.date
        df_hm["day"]   = df_hm["published_at"].dt.day_name()
        df_hm["hour"]  = df_hm["published_at"].dt.hour

        pivot = df_hm.pivot_table(
            values="threat_score", index="hour", columns="day",
            aggfunc="mean", fill_value=0
        )
        days_order = ["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"]
        pivot = pivot.reindex(columns=[d for d in days_order if d in pivot.columns])

        fig_hm = go.Figure(go.Heatmap(
            z=pivot.values, x=pivot.columns, y=pivot.index,
            colorscale=[[0,"#080202"],[0.4,"#3d1515"],[0.7,"#E67E22"],[1,"#E74C3C"]],
            hovertemplate="Hari: %{x}<br>Jam: %{y}:00<br>Threat: %{z:.1f}<extra></extra>",
        ))
        fig_hm.update_layout(**PLOT, height=280,
            title=dict(text="Rata-rata Threat Score per Jam & Hari",
                       font=dict(size=12, color="rgba(255,255,255,0.5)"), x=0),
        )
        st.plotly_chart(fig_hm, use_container_width=True)

    # Konten paling berbahaya
    st.markdown('<div class="section-title">KONTEN PALING BERBAHAYA</div>', unsafe_allow_html=True)
    top5 = df_art.nlargest(5, "threat_score")
    for _, row in top5.iterrows():
        sc  = row["threat_score"]
        col = get_threat_color(sc)
        pub = row["published_at"].strftime("%d %b %Y") if pd.notna(row["published_at"]) else ""
        st.markdown(f"""
        <div class="intel-box critical">
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
                <div style="font-family:'DM Mono',monospace;font-size:1.1rem;
                            color:{col};font-weight:500">{sc:.0f}</div>
                <div style="font-weight:500">{row['title']}</div>
            </div>
            <div style="font-family:'DM Mono',monospace;font-size:.68rem;color:rgba(255,255,255,.3)">
                [{row['source']}] · {pub} ·
                HOAX:{row['hoax_score']:.0f} · HATE:{row['hate_score']:.0f} ·
                PROVOK:{row['provok_score']:.0f}
            </div>
        </div>""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 4 — NARRATIVE WEB
# ══════════════════════════════════════════════════════════════════════════════
with tab4:
    st.markdown('<div class="section-title">PETA NARASI &amp; JARINGAN PENYEBARAN</div>',
                unsafe_allow_html=True)

    if df_narr.empty:
        st.markdown('<div class="intel-box medium">Belum ada data narasi. Coba update data.</div>',
                    unsafe_allow_html=True)
    else:
        NARR_COLORS = ["#E74C3C","#E67E22","#F39C12","#9B59B6","#3498DB"]
        for i in range(0, min(len(df_narr), 6), 2):
            cols = st.columns(2)
            for j, col in enumerate(cols):
                if i+j >= len(df_narr): break
                row  = df_narr.iloc[i+j]
                color = NARR_COLORS[(i+j) % len(NARR_COLORS)]
                rgb   = hex_rgb(color)
                try:
                    kws = json.loads(row["keywords"]) if isinstance(row["keywords"],str) else []
                except Exception:
                    kws = []
                tags = " ".join([
                    f'<span class="keyword-tag" style="background:rgba({rgb},.12);'
                    f'border-color:rgba({rgb},.3);color:{color}">{kw}</span>'
                    for kw in kws[:6]
                ])
                with col:
                    st.markdown(f"""
                    <div class="narrative-card" style="border-color:rgba({rgb},.3)">
                        <div style="font-family:'DM Mono',monospace;font-size:.65rem;
                                    color:rgba(255,255,255,.3);margin-bottom:4px">
                            NARASI {row['id']:02d} · {row['count']} KONTEN
                        </div>
                        <div style="font-size:.9rem;font-weight:500;color:{color};margin-bottom:8px">
                            {row['label']}
                        </div>
                        <div>{tags}</div>
                    </div>""", unsafe_allow_html=True)

    # Network graph keyword co-occurrence
    st.markdown('<div class="section-title">NETWORK KEYWORD CO-OCCURRENCE</div>',
                unsafe_allow_html=True)

    texts = (df_art["title"].fillna("") + " " + df_art["description"].fillna("")).tolist()
    STOP  = {"yang","di","ke","dan","dari","dengan","ini","itu","tidak","untuk",
              "ada","bisa","pada","juga","akan","sudah","a","an","the","in","of","to"}

    all_words = []
    for t in texts:
        words = re.findall(r'[a-zA-Z]{4,}', t.lower())
        all_words.extend([w for w in words if w not in STOP])

    freq     = Counter(all_words)
    top_kws  = [w for w,_ in freq.most_common(20)]

    if len(top_kws) >= 4:
        G = nx.Graph()
        for kw in top_kws:
            G.add_node(kw, weight=freq[kw])
        for i, ka in enumerate(top_kws):
            for kb in top_kws[i+1:]:
                co = sum(1 for t in texts
                         if ka in t.lower() and kb in t.lower())
                if co >= 2:
                    G.add_edge(ka, kb, weight=co)

        if len(G.nodes()) > 0:
            pos_g = nx.spring_layout(G, k=2, seed=42)
            edge_tr = []
            for e in G.edges(data=True):
                x0,y0 = pos_g[e[0]]; x1,y1 = pos_g[e[1]]
                edge_tr.append(go.Scatter(
                    x=[x0,x1,None], y=[y0,y1,None], mode="lines",
                    line=dict(width=min(e[2]["weight"]*0.3+0.5,4),
                              color="rgba(231,76,60,0.2)"),
                    hoverinfo="none", showlegend=False,
                ))
            nx_c, ny_c, ns_c, nt_c = [], [], [], []
            for nd in G.nodes():
                nx_c.append(pos_g[nd][0]); ny_c.append(pos_g[nd][1])
                ns_c.append(min(10+freq[nd]*2, 40))
                nt_c.append(f"<b>{nd}</b><br>frekuensi: {freq[nd]}")
            node_tr = go.Scatter(
                x=nx_c, y=ny_c, mode="markers+text",
                text=top_kws,
                textposition="top center",
                textfont=dict(size=9, color="rgba(255,255,255,0.7)", family="DM Mono"),
                hovertext=nt_c, hoverinfo="text",
                marker=dict(color="#E74C3C", size=ns_c, opacity=0.8,
                            line=dict(color="rgba(255,255,255,0.2)", width=1)),
                showlegend=False,
            )
            fig_net = go.Figure(data=edge_tr+[node_tr])
            fig_net.update_layout(
                **{k:v for k,v in PLOT.items() if k not in ["xaxis","yaxis"]},
                height=420,
                title=dict(text=f"Keyword Network — {monitor_kw}",
                           font=dict(size=12, color="rgba(255,255,255,0.5)"), x=0),
                xaxis=dict(showgrid=False, showticklabels=False, zeroline=False),
                yaxis=dict(showgrid=False, showticklabels=False, zeroline=False),
                hovermode="closest",
            )
            st.plotly_chart(fig_net, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 5 — SPREAD TRACKER
# ══════════════════════════════════════════════════════════════════════════════
with tab5:
    st.markdown('<div class="section-title">SPREAD RATE TRACKER</div>', unsafe_allow_html=True)

    c1, c2, c3 = st.columns(3)
    trend_c = "#E74C3C" if spread["trend"]=="rising" else \
              "#2ECC71" if spread["trend"]=="falling" else "#F39C12"
    with c1:
        st.markdown(f"""
        <div class="metric-card {'red' if spread['score']>=60 else 'yellow' if spread['score']>=40 else 'green'}">
            <div class="metric-num" style="color:{trend_c}">{spread.get('score',0):.0f}</div>
            <div class="metric-label">Spread Score</div>
        </div>""", unsafe_allow_html=True)
    with c2:
        st.markdown(f"""
        <div class="metric-card blue">
            <div class="metric-num" style="color:#4FC3F7">{spread.get('velocity',0):.1f}</div>
            <div class="metric-label">Artikel/Jam</div>
        </div>""", unsafe_allow_html=True)
    with c3:
        trend_lbl = "↑ NAIK" if spread["trend"]=="rising" else \
                    "↓ TURUN" if spread["trend"]=="falling" else "→ STABIL"
        st.markdown(f"""
        <div class="metric-card {'red' if spread['trend']=='rising' else 'green' if spread['trend']=='falling' else 'yellow'}">
            <div class="metric-num" style="color:{trend_c}">{trend_lbl}</div>
            <div class="metric-label">Tren Penyebaran</div>
        </div>""", unsafe_allow_html=True)

    # Volume per jam
    df_ts2 = df_art.dropna(subset=["published_at"]).copy()
    if not df_ts2.empty:
        df_ts2["hour"] = df_ts2["published_at"].dt.floor("h")
        hourly = df_ts2.groupby("hour").agg(
            count=("id","count"),
            avg_threat=("threat_score","mean"),
        ).reset_index()

        fig_hr = make_subplots(specs=[[{"secondary_y":True}]])
        fig_hr.add_trace(go.Bar(
            x=hourly["hour"], y=hourly["count"], name="Volume",
            marker_color="#E74C3C", marker_opacity=0.7,
        ), secondary_y=False)
        fig_hr.add_trace(go.Scatter(
            x=hourly["hour"], y=hourly["avg_threat"], name="Avg Threat",
            line=dict(color="#F39C12", width=2), mode="lines",
        ), secondary_y=True)
        fig_hr.update_layout(**PLOT, height=280,
            title=dict(text="Volume & Threat Score per Jam",
                       font=dict(size=12, color="rgba(255,255,255,0.5)"), x=0),
            hovermode="x unified",
            legend=dict(orientation="h", y=-0.25,
                        font=dict(color="rgba(255,255,255,0.4)", size=10)),
        )
        st.plotly_chart(fig_hr, use_container_width=True)

    # Alert history
    st.markdown('<div class="section-title">RIWAYAT ALERT</div>', unsafe_allow_html=True)
    df_alrt_mon = df_alrt[df_alrt["monitor_id"]==monitor_id] if not df_alrt.empty else pd.DataFrame()

    if df_alrt_mon.empty:
        st.markdown('<div class="intel-box low">Belum ada alert untuk keyword ini.</div>',
                    unsafe_allow_html=True)
    else:
        for _, row in df_alrt_mon.head(15).iterrows():
            sc   = row["threat_score"]
            col  = get_threat_color(sc)
            cat  = THREAT_CATEGORIES.get(row["alert_type"],{})
            crat = row["created_at"].strftime("%d %b %H:%M") \
                   if pd.notna(row["created_at"]) else ""
            st.markdown(f"""
            <div class="alert-item">
                <div class="alert-dot" style="background:{col}"></div>
                <div>
                    <div class="alert-text">{row['message']}</div>
                    <div class="alert-meta">
                        {crat} · {cat.get('label',row['alert_type'])} ·
                        <span style="color:{col}">THREAT: {sc:.0f}/100</span>
                    </div>
                </div>
            </div>""", unsafe_allow_html=True)

        if st.button("✓ Tandai semua sudah dibaca"):
            mark_alerts_read()
            clear_cache()
            st.rerun()


# ══════════════════════════════════════════════════════════════════════════════
# TAB 6 — LAPORAN
# ══════════════════════════════════════════════════════════════════════════════
with tab6:
    st.markdown('<div class="section-title">THREAT INTELLIGENCE REPORT</div>', unsafe_allow_html=True)

    now_rpt  = datetime.now().strftime("%d %B %Y %H:%M")
    top3     = df_art.nlargest(3,"threat_score")
    top_src  = df_art.groupby("source")["threat_score"].mean().sort_values(ascending=False).head(5)
    n_high   = int((df_art["threat_score"]>=60).sum())
    n_kritis = int((df_art["threat_score"]>=80).sum())

    narr_txt = ""
    if not df_narr.empty:
        for _, nr in df_narr.head(4).iterrows():
            try:
                kws = json.loads(nr["keywords"])
            except Exception:
                kws = []
            narr_txt += f"   {nr['id']}. {nr['label']} — {', '.join(kws[:4])} ({nr['count']} konten)\n"
    else:
        narr_txt = "   Belum ada data narasi\n"

    report_text = f"""
╔══════════════════════════════════════════════════════════════════╗
║          LAPORAN THREAT INTELLIGENCE — DISINFORMASI             ║
║               INDONESIA DIGITAL SPACE MONITORING               ║
╚══════════════════════════════════════════════════════════════════╝

NOMOR LAPORAN  : THREAT-{monitor_id:04d}-{datetime.now().strftime('%Y%m%d')}
TANGGAL        : {now_rpt}
SISTEM         : THREAT INTEL Dashboard v1.0
KEYWORD        : {monitor_kw}
KLASIFIKASI    : TERBUKA (Sumber Publik)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. RINGKASAN EKSEKUTIF
   Total Konten Dipantau : {n} artikel
   Ancaman Kritis (≥80)  : {n_kritis}
   Ancaman Tinggi (≥60)  : {n_high}
   Rata-rata Threat Score: {avg_thr:.1f}/100
   Level Keseluruhan     : {get_threat_level(avg_thr)}
   Trend Penyebaran      : {spread.get('trend','N/A').upper()}

2. BREAKDOWN KOMPONEN ANCAMAN
   Hoax Score rata-rata     : {df_art['hoax_score'].mean():.1f}/100
   Hate Speech rata-rata    : {df_art['hate_score'].mean():.1f}/100
   Provokasi rata-rata      : {df_art['provok_score'].mean():.1f}/100
   Konten hoaks terdeteksi  : {n_hoax}
   Konten hate speech       : {n_hate}
   Konten provokatif        : {n_provok}

3. SPREAD RATE
   Spread Score  : {spread.get('score',0):.1f}/100
   Velocity      : {spread.get('velocity',0):.2f} artikel/jam
   Peak Time     : {spread.get('peak_hour','N/A')}
   Trend         : {spread.get('trend','stable').upper()}

4. NARASI YANG TERIDENTIFIKASI
{narr_txt}
5. KONTEN PALING BERBAHAYA
{chr(10).join(f"   {i+1}. [{r['source']}] {str(r['title'])[:65]}... (THREAT:{r['threat_score']:.0f})"
              for i,(_, r) in enumerate(top3.iterrows()))}

6. SUMBER BERISIKO TINGGI
{chr(10).join(f"   {i+1}. {src} — avg threat: {sc:.0f}/100"
              for i,(src,sc) in enumerate(top_src.items()))}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
[AKHIR LAPORAN] — THREAT INTEL System v1.0
Sumber: Data publik (NewsAPI) — Analisis otomatis rule-based NLP
"""

    st.markdown(f'<div class="report-box">{report_text}</div>', unsafe_allow_html=True)

    c1, c2 = st.columns(2)
    with c1:
        st.download_button(
            "⬇ DOWNLOAD LAPORAN (.txt)",
            data=report_text,
            file_name=f"threat_report_{monitor_kw.replace(' ','_')}_{datetime.now().strftime('%Y%m%d')}.txt",
            mime="text/plain",
        )
    with c2:
        csv = df_art[["title","source","published_at","threat_score",
                      "hoax_score","hate_score","provok_score","url"]].to_csv(index=False)
        st.download_button(
            "⬇ EXPORT DATA (.csv)",
            data=csv,
            file_name=f"threat_data_{monitor_kw.replace(' ','_')}_{datetime.now().strftime('%Y%m%d')}.csv",
            mime="text/csv",
        )
