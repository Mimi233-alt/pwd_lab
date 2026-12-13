"""
app.py - Dashboard interactif (Streamlit) pour le Sujet 5 : Cryptanalyse des mots de passe.

Lit les résultats produits par cracker.py (results/dictionary_results.csv et
results/bruteforce_results.csv) et les affiche sous forme de graphiques
interactifs et de tableaux, dans une interface web locale au design clair et épuré.

Usage (depuis pwd_lab, venv activé) :
    streamlit run src\\app.py
"""
import os

import pandas as pd
import plotly.express as px
import streamlit as st

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

PROFILE_ORDER = ["faible", "moyen", "fort"]
ALGO_ORDER = ["sha256_nosalt", "sha256_salted", "bcrypt", "argon2"]
ALGO_LABELS = {
    "sha256_nosalt": "SHA-256 (sans sel)",
    "sha256_salted": "SHA-256 (avec sel)",
    "bcrypt": "bcrypt",
    "argon2": "Argon2",
}

# Palette claire et professionnelle : rouge (peu sûr) -> bleu marine (robuste)
PALETTE = {
    "sha256_nosalt": "#E5533C",
    "sha256_salted": "#F2A541",
    "bcrypt": "#2E8B8B",
    "argon2": "#1F3864",
}
BG = "#FFFFFF"
CARD_BG = "#F7F9FC"
BORDER = "#E3E8EF"
ACCENT = "#1F3864"
TEXT_MUTED = "#6B7280"

st.set_page_config(
    page_title="Cryptanalyse des mots de passe — Sujet 5",
    page_icon="🔐",
    layout="wide",
)

# ---------------------------------------------------------------- style
st.markdown(
    f"""
    <style>
        #MainMenu, footer, header {{visibility: hidden;}}
        .stApp {{ background-color: {BG}; }}
        .block-container {{padding-top: 1.5rem; padding-bottom: 2rem;}}

        .hero {{
            background: {CARD_BG};
            padding: 1.8rem 2.2rem;
            border-radius: 14px;
            margin-bottom: 1.8rem;
            border: 1px solid {BORDER};
            border-left: 5px solid {ACCENT};
        }}
        .hero h1 {{
            color: #1A1F2B; font-size: 1.9rem; margin: 0 0 0.3rem 0; font-weight: 700;
        }}
        .hero p {{
            color: {TEXT_MUTED}; font-size: 0.95rem; margin: 0;
        }}
        .hero .tag {{
            display: inline-block; background: {ACCENT}14; color: {ACCENT};
            border: 1px solid {ACCENT}44; border-radius: 20px; padding: 2px 12px;
            font-size: 0.75rem; margin-top: 0.8rem; font-weight: 600; letter-spacing: 0.5px;
        }}

        div[data-testid="stMetric"] {{
            background: {CARD_BG}; border: 1px solid {BORDER};
            border-radius: 12px; padding: 1rem 1.2rem;
        }}
        div[data-testid="stMetricLabel"] {{ color: {TEXT_MUTED}; }}
        div[data-testid="stMetricValue"] {{ color: #1A1F2B; }}

        .stTabs [data-baseweb="tab-list"] {{ gap: 4px; border-bottom: 1px solid {BORDER}; }}
        .stTabs [data-baseweb="tab"] {{
            background: transparent; border-radius: 8px 8px 0 0; padding: 10px 18px;
            color: {TEXT_MUTED};
        }}
        .stTabs [aria-selected="true"] {{
            background: {ACCENT}10 !important; color: {ACCENT} !important;
            border-bottom: 2px solid {ACCENT};
        }}

        .footnote {{ color: {TEXT_MUTED}; font-size: 0.85rem; margin-top: 0.4rem; }}
    </style>
    """,
    unsafe_allow_html=True,
)

PLOTLY_LAYOUT = dict(
    template="plotly_white",
    paper_bgcolor=BG,
    plot_bgcolor=BG,
    font=dict(color="#1A1F2B", size=13),
    legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    margin=dict(t=30, l=10, r=10, b=10),
)


@st.cache_data
def load_data():
    dict_path = os.path.join(RESULTS_DIR, "dictionary_results.csv")
    brute_path = os.path.join(RESULTS_DIR, "bruteforce_results.csv")
    if not (os.path.exists(dict_path) and os.path.exists(brute_path)):
        return None, None
    dict_df = pd.read_csv(dict_path)
    brute_df = pd.read_csv(brute_path)
    dict_df["algo_label"] = dict_df["hash_type"].map(ALGO_LABELS)
    brute_df["algo_label"] = brute_df["hash_type"].map(ALGO_LABELS)
    return dict_df, brute_df


def color_map(df):
    return {ALGO_LABELS[k]: v for k, v in PALETTE.items() if ALGO_LABELS[k] in df["algo_label"].unique()}


# ---------------------------------------------------------------- en-tête
st.markdown(
    """
    <div class="hero">
        <h1>🔐 Cryptanalyse des mots de passe</h1>
        <p>Comparaison expérimentale des stratégies de cassage et des protections —
        SHA-256, sel, bcrypt, Argon2</p>
        <span class="tag">SUJET 5 · 5CIRM-G1 · EMSI CASABLANCA</span>
    </div>
    """,
    unsafe_allow_html=True,
)

dict_df, brute_df = load_data()

if dict_df is None:
    st.error(
        "Résultats introuvables. Lance d'abord `python src\\cracker.py` "
        "depuis le dossier pwd_lab pour générer les fichiers de résultats."
    )
    st.stop()

tab_overview, tab_dict, tab_brute, tab_data = st.tabs(
    ["📊  Vue d'ensemble", "📖  Attaque par dictionnaire", "🧮  Brute force", "📂  Données brutes"]
)

# ---------------------------------------------------------------- vue d'ensemble
with tab_overview:
    n_users = dict_df["user"].nunique()
    n_cracked = dict_df.loc[dict_df["hash_type"] == "sha256_nosalt", "cracked"].sum()
    fastest = dict_df.groupby("algo_label")["attempts_per_sec"].mean().idxmax()
    slowest = dict_df.groupby("algo_label")["attempts_per_sec"].mean().idxmin()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Comptes analysés", n_users)
    c2.metric("Mots de passe faibles cassés", f"{n_cracked}/20")
    c3.metric("Algorithme le plus rapide", fastest)
    c4.metric("Algorithme le plus résistant", slowest)

    st.write("")
    st.subheader("Taux de récupération par profil et par algorithme")
    rates = (
        dict_df.groupby(["profile", "algo_label"])["cracked"]
        .mean().mul(100).reset_index()
    )
    fig = px.bar(
        rates, x="profile", y="cracked", color="algo_label", barmode="group",
        category_orders={"profile": PROFILE_ORDER},
        color_discrete_map=color_map(dict_df),
        labels={"profile": "Profil", "cracked": "Taux de récupération (%)", "algo_label": ""},
    )
    fig.update_yaxes(range=[0, 105], gridcolor=BORDER)
    fig.update_xaxes(gridcolor=BORDER)
    fig.update_layout(**PLOTLY_LAYOUT)
    st.plotly_chart(fig, use_container_width=True)
    st.markdown(
        '<p class="footnote">Les mots de passe faibles sont retrouvés à 100 % quel que '
        "soit l'algorithme. Les profils moyen et fort résistent à l'attaque par "
        "dictionnaire testée ici.</p>",
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------- dictionnaire
with tab_dict:
    st.subheader("Détail par compte")
    profile_filter = st.multiselect("Filtrer par profil", PROFILE_ORDER, default=PROFILE_ORDER)
    filtered = dict_df[dict_df["profile"].isin(profile_filter)]
    st.dataframe(
        filtered[["user", "profile", "algo_label", "cracked", "password_found",
                  "attempts", "time_s", "attempts_per_sec"]]
        .rename(columns={"algo_label": "algorithme"}),
        use_container_width=True, hide_index=True,
    )

    st.subheader("Vitesse d'attaque (essais/seconde)")
    speed = dict_df.groupby("algo_label")["attempts_per_sec"].mean().reset_index()
    fig2 = px.bar(
        speed, x="algo_label", y="attempts_per_sec", log_y=True,
        color="algo_label", color_discrete_map=color_map(dict_df),
        labels={"algo_label": "", "attempts_per_sec": "Essais/seconde (échelle log)"},
    )
    fig2.update_layout(**PLOTLY_LAYOUT, showlegend=False)
    fig2.update_xaxes(gridcolor=BORDER)
    fig2.update_yaxes(gridcolor=BORDER)
    st.plotly_chart(fig2, use_container_width=True)

# ---------------------------------------------------------------- brute force
with tab_brute:
    st.subheader("Recherche exhaustive sur 4 caractères")
    st.dataframe(
        brute_df[["algo_label", "charset", "space_size", "cracked", "password_found",
                  "attempts", "time_s", "attempts_per_sec", "coverage_percent"]]
        .rename(columns={"algo_label": "algorithme"}),
        use_container_width=True, hide_index=True,
    )

    st.subheader("Couverture de l'espace de recherche atteinte")
    fig3 = px.bar(
        brute_df, x="algo_label", y="coverage_percent", color="charset", barmode="group",
        color_discrete_sequence=["#2E8B8B", "#F2A541"],
        labels={"algo_label": "", "coverage_percent": "Couverture (%)", "charset": "Espace"},
    )
    fig3.update_layout(**PLOTLY_LAYOUT)
    fig3.update_xaxes(gridcolor=BORDER)
    fig3.update_yaxes(gridcolor=BORDER)
    st.plotly_chart(fig3, use_container_width=True)
    st.markdown(
        '<p class="footnote">SHA-256 couvre 100 % de l\'espace testé quasi '
        "instantanément. bcrypt et Argon2 sont bornés à 15 secondes : leur faible "
        "couverture illustre leur résistance au brute force.</p>",
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------- données brutes
with tab_data:
    st.subheader("dictionary_results.csv")
    st.dataframe(dict_df.drop(columns="algo_label"), use_container_width=True, hide_index=True)
    st.subheader("bruteforce_results.csv")
    st.dataframe(brute_df.drop(columns="algo_label"), use_container_width=True, hide_index=True)