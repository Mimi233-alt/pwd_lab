
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from pathlib import Path

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="CYBERLAB | Password Security",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

ROOT = Path(__file__).resolve().parent.parent

# --------------------------------------------------
# CSS DESIGN SYSTEM
# --------------------------------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
    --bg: #080d18;
    --panel: #101a2b;
    --panel2: #142137;
    --border: rgba(148,163,184,.13);
    --text: #edf3ff;
    --muted: #8ea1bb;
    --blue: #38bdf8;
    --purple: #a78bfa;
    --green: #34d399;
}

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background:
        radial-gradient(ellipse at 10% 0%, rgba(56,189,248,.09), transparent 35%),
        radial-gradient(ellipse at 90% 10%, rgba(167,139,250,.08), transparent 35%),
        var(--bg);
    color: var(--text);
}

header[data-testid="stHeader"] {
    background: transparent;
}

.block-container {
    max-width: 1450px;
    padding-top: 2rem;
    padding-bottom: 3rem;
}

[data-testid="stSidebar"] {
    background: #0b1322;
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] * {
    color: var(--text);
}

[data-testid="stSidebar"] .stRadio label {
    padding: 8px 10px;
    border-radius: 9px;
}

h1, h2, h3 {
    font-family: 'Space Grotesk', sans-serif !important;
    color: var(--text) !important;
}

p, label, span {
    color: var(--text);
}

.hero {
    background: linear-gradient(120deg, #142b49, #171b39 60%, #20204a);
    border: 1px solid rgba(56,189,248,.22);
    border-radius: 22px;
    padding: 32px;
    margin-bottom: 25px;
    position: relative;
    overflow: hidden;
}

.hero:after {
    content: " ";
    position: absolute;
    width: 260px;
    height: 260px;
    right: -70px;
    top: -100px;
    border-radius: 50%;
    background: rgba(56,189,248,.13);
    filter: blur(3px);
}

.eyebrow {
    color: #7dd3fc;
    font-size: 11px;
    letter-spacing: 3px;
    font-weight: 800;
    text-transform: uppercase;
}

.hero-title {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 38px;
    line-height: 1.2;
    font-weight: 800;
    margin: 12px 0;
    color: white;
}

.hero-description {
    color: #b8c9df;
    font-size: 14px;
    max-width: 680px;
    line-height: 1.8;
}

.metric-card {
    background: linear-gradient(145deg, #142239, #101a2b);
    border: 1px solid var(--border);
    border-radius: 17px;
    padding: 20px;
    min-height: 140px;
    box-shadow: 0 8px 30px rgba(0,0,0,.13);
}

.metric-label {
    color: #91a6c1;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: .5px;
}

.metric-value {
    color: white;
    font-family: 'Space Grotesk', sans-serif;
    font-size: 31px;
    font-weight: 700;
    margin-top: 12px;
}

.metric-note {
    color: #7dd3fc;
    font-size: 11px;
    margin-top: 5px;
}

.section-heading {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 21px;
    font-weight: 700;
    margin: 27px 0 15px;
    color: #f1f5ff;
}

.panel {
    background: #101a2b;
    border: 1px solid var(--border);
    border-radius: 17px;
    padding: 20px;
    margin-bottom: 15px;
}

.panel-title {
    font-size: 14px;
    font-weight: 700;
    color: #e7efff;
    margin-bottom: 5px;
}

.panel-subtitle {
    color: #8298b5;
    font-size: 11px;
    margin-bottom: 16px;
}

.status {
    display: inline-block;
    background: rgba(52,211,153,.1);
    border: 1px solid rgba(52,211,153,.3);
    color: #6ee7b7;
    border-radius: 30px;
    padding: 6px 12px;
    font-size: 11px;
    font-weight: 700;
}

.info-box {
    background: rgba(56,189,248,.07);
    border-left: 3px solid #38bdf8;
    padding: 15px 18px;
    border-radius: 8px;
    color: #bfd5ed;
    font-size: 13px;
    line-height: 1.7;
    margin: 15px 0;
}

.footer {
    border-top: 1px solid var(--border);
    margin-top: 45px;
    padding-top: 18px;
    color: #71839c;
    font-size: 11px;
    text-align: center;
}

div[data-testid="stDataFrame"] {
    border: 1px solid var(--border);
    border-radius: 12px;
}

.stTabs [data-baseweb="tab-list"] {
    gap: 12px;
}

.stTabs [data-baseweb="tab"] {
    background: #111d30;
    border-radius: 9px;
    padding: 10px 18px;
}

.stTabs [aria-selected="true"] {
    background: #183b5b !important;
}

</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# DATA
# --------------------------------------------------

@st.cache_data
def load_data():
    passwords = pd.read_csv(ROOT / "data/passwords.csv")
    dictionary = pd.read_csv(ROOT / "results/dictionary_results.csv")
    benchmark = pd.read_csv(ROOT / "results/benchmark_results.csv")
    return passwords, dictionary, benchmark

try:
    passwords, dictionary, benchmark = load_data()
except Exception as error:
    st.error(f"Erreur de chargement des données : {error}")
    st.stop()

# --------------------------------------------------
# COLORS AND PLOTLY THEME
# --------------------------------------------------

COLORS = {
    "Faible": "#fb7185",
    "Moyen": "#fbbf24",
    "Fort": "#34d399"
}

def style_chart(fig, height=350):
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#c6d5e8", family="Inter"),
        margin=dict(l=15, r=15, t=35, b=15),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            orientation="h",
            y=1.12
        ),
        xaxis=dict(
            gridcolor="rgba(148,163,184,.08)",
            zerolinecolor="rgba(148,163,184,.08)"
        ),
        yaxis=dict(
            gridcolor="rgba(148,163,184,.08)",
            zerolinecolor="rgba(148,163,184,.08)"
        )
    )
    return fig

# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

with st.sidebar:
    st.markdown("""
    <div style="padding:12px 0 25px">
        <div style="font-size:29px">◈ <b style="color:#7dd3fc">CYBER</b><b>LAB</b></div>
        <div style="color:#8095b1;font-size:10px;letter-spacing:2px">
            SECURITY ANALYTICS PLATFORM
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("### NAVIGATION")

    page = st.radio(
        "Menu",
        [
            "Overview",
            "Dataset Explorer",
            "Dictionary Attack",
            "Algorithm Benchmark",
            "Visual Analytics",
            "About Project"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("""
    <div class="panel">
        <div class="metric-label">SYSTEM STATUS</div>
        <div style="color:#34d399;font-weight:700;margin-top:8px">
            ● EXPERIMENTAL MODE
        </div>
        <div style="color:#8ea1bb;font-size:11px;margin-top:8px">
            Synthetic laboratory data
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.caption("PASSWORD SECURITY LAB · 2026")

# --------------------------------------------------
# HERO
# --------------------------------------------------

def hero(title, description, tag="PASSWORD SECURITY RESEARCH"):
    st.markdown(f"""
    <div class="hero">
        <div class="eyebrow">{tag}</div>
        <div class="hero-title">{title}</div>
        <div class="hero-description">{description}</div>
    </div>
    """, unsafe_allow_html=True)

def metric_card(label, value, note):
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">{label}</div>
        <div class="metric-value">{value}</div>
        <div class="metric-note">{note}</div>
    </div>
    """, unsafe_allow_html=True)

# --------------------------------------------------
# OVERVIEW
# --------------------------------------------------

if page == "Overview":

    hero(
        "Password Security Intelligence",
        "A laboratory environment for evaluating password strength, "
        "dictionary attack resistance and cryptographic storage algorithms."
    )

    recovered = int(dictionary["sha256_found"].astype(bool).sum())
    total = len(passwords)
    rate = recovered / total * 100 if total else 0

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        metric_card("TOTAL PASSWORDS", total, "Synthetic test records")

    with c2:
        metric_card("ALGORITHMS", len(benchmark), "Storage methods evaluated")

    with c3:
        metric_card("RECOVERY RATE", f"{rate:.1f}%", "Dictionary experiment")

    with c4:
        metric_card("PROFILES", passwords["profile"].nunique(), "Strength categories")

    st.markdown('<div class="section-heading">Research overview</div>',
                unsafe_allow_html=True)

    left, right = st.columns([1.2, 1])

    with left:
        counts = passwords["profile"].value_counts().reindex(
            ["Faible", "Moyen", "Fort"], fill_value=0
        )

        fig = go.Figure(go.Pie(
            labels=counts.index,
            values=counts.values,
            hole=.68,
            marker=dict(
                colors=[COLORS[x] for x in counts.index],
                line=dict(color="#101a2b", width=4)
            ),
            textinfo="label+percent"
        ))

        fig.update_layout(
            annotations=[dict(
                text=f"{total}<br><span style='font-size:10px'>RECORDS</span>",
                x=.5, y=.5, showarrow=False,
                font=dict(size=22, color="white")
            )]
        )

        st.markdown('<div class="panel"><div class="panel-title">Password distribution</div><div class="panel-subtitle">Classification by strength profile</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(style_chart(fig, 330), use_container_width=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with right:
        summary = benchmark[["algorithm", "avg_creation_ms"]].copy()

        fig = px.bar(
            summary,
            x="algorithm",
            y="avg_creation_ms",
            color="algorithm",
            log_y=True,
            color_discrete_sequence=["#38bdf8", "#a78bfa", "#34d399", "#fbbf24"]
        )
        fig.update_layout(showlegend=False)
        fig.update_yaxes(title="Milliseconds (log scale)")
        fig.update_xaxes(title="")

        st.markdown('<div class="panel"><div class="panel-title">Hashing performance</div><div class="panel-subtitle">Average creation time · logarithmic scale</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(style_chart(fig, 330), use_container_width=True)
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="info-box">KEY FINDING — The dictionary experiment recovered 10 of 15 synthetic passwords. The results demonstrate the importance of password complexity and dedicated password hashing algorithms.</div>',
                unsafe_allow_html=True)

# --------------------------------------------------
# DATASET EXPLORER
# --------------------------------------------------

elif page == "Dataset Explorer":

    hero(
        "Dataset Explorer",
        "Explore the experimental password dataset and inspect its statistical composition.",
        "DATA MANAGEMENT"
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        metric_card("DATA RECORDS", len(passwords), "Total observations")
    with c2:
        metric_card("AVERAGE LENGTH", f"{passwords['length'].mean():.1f}", "Characters")
    with c3:
        metric_card("MISSING VALUES", int(passwords.isnull().sum().sum()), "Data quality check")

    st.markdown('<div class="section-heading">Dataset records</div>',
                unsafe_allow_html=True)

    selected_profiles = st.multiselect(
        "Filter by profile",
        options=["Faible", "Moyen", "Fort"],
        default=["Faible", "Moyen", "Fort"]
    )

    filtered = passwords[passwords["profile"].isin(selected_profiles)]

    st.dataframe(
        filtered[["id", "profile", "length"]],
        use_container_width=True,
        hide_index=True
    )

    fig = px.histogram(
        filtered,
        x="length",
        color="profile",
        color_discrete_map=COLORS,
        barmode="group",
        title="Password length distribution"
    )

    st.plotly_chart(style_chart(fig), use_container_width=True)

# --------------------------------------------------
# DICTIONARY ATTACK
# --------------------------------------------------

elif page == "Dictionary Attack":

    hero(
        "Dictionary Attack Analysis",
        "Evaluation of dictionary-based password recovery against synthetic SHA-256 hashes.",
        "ATTACK SIMULATION"
    )

    recovered = int(dictionary["sha256_found"].astype(bool).sum())
    total = len(dictionary)

    c1, c2, c3 = st.columns(3)

    with c1:
        metric_card("RECOVERED", f"{recovered}/{total}", "Matching candidates")

    with c2:
        metric_card("SUCCESS RATE", f"{100*recovered/total:.1f}%", "Overall recovery")

    with c3:
        metric_card("WORDLIST SIZE", 47, "Candidates in experiment")

    grouped = dictionary.groupby("profile").agg(
        total=("id", "count"),
        recovered=("sha256_found", "sum")
    ).reset_index()

    grouped["rate"] = grouped["recovered"] / grouped["total"] * 100

    fig = px.bar(
        grouped,
        x="profile",
        y="rate",
        color="profile",
        color_discrete_map=COLORS,
        text="rate",
        range_y=[0, 110],
        title="Recovery rate by password profile"
    )

    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside")
    fig.update_layout(showlegend=False)
    fig.update_yaxes(title="Recovery rate (%)")

    st.plotly_chart(style_chart(fig), use_container_width=True)

    st.markdown('<div class="section-heading">Detailed experiment results</div>',
                unsafe_allow_html=True)

    st.dataframe(
        dictionary,
        use_container_width=True,
        hide_index=True
    )

    st.markdown("""
    <div class="info-box">
    INTERPRETATION — The dictionary recovered the weak and medium passwords
    included in the candidate list. The strong passwords were not recovered.
    Adding a salt does not prevent candidate testing; it prevents direct
    reuse of precomputed hash tables across different salts.
    </div>
    """, unsafe_allow_html=True)

# --------------------------------------------------
# ALGORITHM BENCHMARK
# --------------------------------------------------

elif page == "Algorithm Benchmark":

    hero(
        "Cryptographic Algorithm Benchmark",
        "Comparative performance evaluation of SHA-256, salted SHA-256, bcrypt and Argon2id.",
        "PERFORMANCE ANALYTICS"
    )

    st.dataframe(
        benchmark,
        use_container_width=True,
        hide_index=True
    )

    tab1, tab2, tab3 = st.tabs([
        "Creation time",
        "Verification time",
        "Throughput"
    ])

    with tab1:
        fig = px.bar(
            benchmark,
            x="algorithm",
            y="avg_creation_ms",
            color="algorithm",
            log_y=True,
            title="Average hash creation time"
        )
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig), use_container_width=True)

    with tab2:
        fig = px.bar(
            benchmark,
            x="algorithm",
            y="avg_verification_ms",
            color="algorithm",
            log_y=True,
            title="Average verification time"
        )
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig), use_container_width=True)

    with tab3:
        fig = px.bar(
            benchmark,
            x="algorithm",
            y="hashes_per_second",
            color="algorithm",
            log_y=True,
            title="Approximate hashes per second"
        )
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig), use_container_width=True)

    st.markdown("""
    <div class="info-box">
    SECURITY NOTE — SHA-256 is a general-purpose cryptographic hash and is
    extremely fast. bcrypt and Argon2id are password hashing algorithms
    designed to make repeated password guesses more expensive.
    </div>
    """, unsafe_allow_html=True)

# --------------------------------------------------
# VISUAL ANALYTICS
# --------------------------------------------------

elif page == "Visual Analytics":

    hero(
        "Visual Analytics Center",
        "A consolidated view of experimental results and performance indicators.",
        "DATA VISUALIZATION"
    )

    figures = [
        ("Hash creation performance", "creation_time.png"),
        ("Hash verification performance", "verification_time.png"),
        ("Dictionary recovery rate", "recovery_rate.png")
    ]

    for title, filename in figures:
        path = ROOT / "results" / "figures" / filename

        if path.exists():
            st.markdown(
                f'<div class="section-heading">{title}</div>',
                unsafe_allow_html=True
            )
            st.image(str(path), use_container_width=True)
        else:
            st.warning(f"Missing figure: {filename}")

# --------------------------------------------------
# ABOUT
# --------------------------------------------------

elif page == "About Project":

    hero(
        "About the Research",
        "An academic project focused on password cryptanalysis and comparative password storage protection.",
        "PROJECT INFORMATION"
    )

    st.markdown("""
    <div class="panel">
        <div class="panel-title">Research objectives</div>
        <br>
        <p>01 — Generate a controlled synthetic password dataset.</p>
        <p>02 — Compare unsalted and salted SHA-256.</p>
        <p>03 — Simulate a dictionary attack in a controlled environment.</p>
        <p>04 — Benchmark bcrypt and Argon2id.</p>
        <p>05 — Visualize the results and evaluate security implications.</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="info-box">
    SCOPE — All experiments are performed exclusively on synthetic laboratory
    data. The results are educational and do not represent a test against
    real user accounts.
    </div>
    """, unsafe_allow_html=True)

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.markdown("""
<div class="footer">
    ◈ CYBERLAB — PASSWORD SECURITY ANALYTICS<br>
    Academic Research Project · Synthetic Data Only · 2026
</div>
""", unsafe_allow_html=True)
