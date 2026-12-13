"""
visualize.py - Étape 4 : graphiques et tableaux à partir des résultats du cracker.

Lit results/dictionary_results.csv et results/bruteforce_results.csv, et produit :
  - results/taux_recuperation.png : barres du % de comptes cassés par profil/algo
  - results/essais_par_seconde.png : barres (échelle log) des essais/sec par algo
  - results/bruteforce_couverture.png : barres de la couverture d'espace atteinte
  - results/tableau_recapitulatif.csv : un tableau de synthèse pour le rapport

Usage (depuis pwd_lab, venv activé) :
    python src\\visualize.py
"""
import os

import matplotlib.pyplot as plt
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

PROFILE_ORDER = ["faible", "moyen", "fort"]
ALGO_ORDER = ["sha256_nosalt", "sha256_salted", "bcrypt", "argon2"]
ALGO_LABELS = {
    "sha256_nosalt": "SHA-256\n(sans sel)",
    "sha256_salted": "SHA-256\n(avec sel)",
    "bcrypt": "bcrypt",
    "argon2": "Argon2",
}


def chart_taux_recuperation(dict_df):
    """Taux de récupération (%) par profil et par algorithme."""
    rates = (
        dict_df.groupby(["profile", "hash_type"])["cracked"]
        .mean().mul(100).unstack()
        .reindex(index=PROFILE_ORDER, columns=ALGO_ORDER)
    )

    fig, ax = plt.subplots(figsize=(8, 5))
    rates.plot(kind="bar", ax=ax)
    ax.set_ylabel("Taux de récupération (%)")
    ax.set_xlabel("Profil de mot de passe")
    ax.set_title("Taux de récupération par profil et par algorithme\n(attaque par dictionnaire)")
    ax.set_ylim(0, 105)
    ax.legend([ALGO_LABELS[a] for a in ALGO_ORDER], title="Algorithme")
    ax.set_xticklabels(PROFILE_ORDER, rotation=0)
    fig.tight_layout()
    path = os.path.join(RESULTS_DIR, "taux_recuperation.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print("Graphique créé :", path)
    return rates


def chart_essais_par_seconde(dict_df, brute_df):
    """Essais/seconde moyens par algorithme (dictionnaire + brute force combinés)."""
    dict_rate = dict_df.groupby("hash_type")["attempts_per_sec"].mean()
    brute_rate = brute_df.groupby("hash_type")["attempts_per_sec"].mean()

    combined = pd.DataFrame({
        "Dictionnaire": dict_rate,
        "Brute force": brute_rate,
    }).reindex(ALGO_ORDER)

    fig, ax = plt.subplots(figsize=(8, 5))
    combined.plot(kind="bar", ax=ax, logy=True)
    ax.set_ylabel("Essais par seconde (échelle log)")
    ax.set_xlabel("Algorithme")
    ax.set_title("Vitesse d'attaque par algorithme")
    ax.set_xticklabels([ALGO_LABELS[a].replace("\n", " ") for a in ALGO_ORDER], rotation=20)
    fig.tight_layout()
    path = os.path.join(RESULTS_DIR, "essais_par_seconde.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print("Graphique créé :", path)
    return combined


def chart_bruteforce_couverture(brute_df):
    """Couverture (%) de l'espace de recherche atteinte en brute force, par algo/charset."""
    pivot = brute_df.pivot_table(
        index="hash_type", columns="charset", values="coverage_percent"
    ).reindex(ALGO_ORDER)

    fig, ax = plt.subplots(figsize=(8, 5))
    pivot.plot(kind="bar", ax=ax)
    ax.set_ylabel("Espace de recherche couvert (%)")
    ax.set_xlabel("Algorithme")
    ax.set_title("Couverture de l'espace de recherche en brute force\n(4 caractères, temps borné)")
    ax.set_xticklabels([ALGO_LABELS[a].replace("\n", " ") for a in ALGO_ORDER], rotation=20)
    fig.tight_layout()
    path = os.path.join(RESULTS_DIR, "bruteforce_couverture.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print("Graphique créé :", path)


def write_tableau_recapitulatif(rates, combined):
    """Un seul tableau de synthèse, pratique à coller dans le rapport LaTeX."""
    table = pd.DataFrame({
        "Taux récup. faible (%)": rates.loc["faible"],
        "Taux récup. moyen (%)": rates.loc["moyen"],
        "Taux récup. fort (%)": rates.loc["fort"],
        "Essais/s (dictionnaire)": combined["Dictionnaire"],
        "Essais/s (brute force)": combined["Brute force"],
    }).reindex(ALGO_ORDER)
    table.index.name = "Algorithme"
    path = os.path.join(RESULTS_DIR, "tableau_recapitulatif.csv")
    table.round(1).to_csv(path)
    print("Tableau créé :", path)
    print("\n", table.round(1))


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    dict_df = pd.read_csv(os.path.join(RESULTS_DIR, "dictionary_results.csv"))
    brute_df = pd.read_csv(os.path.join(RESULTS_DIR, "bruteforce_results.csv"))

    rates = chart_taux_recuperation(dict_df)
    combined = chart_essais_par_seconde(dict_df, brute_df)
    chart_bruteforce_couverture(brute_df)
    write_tableau_recapitulatif(rates, combined)


if __name__ == "__main__":
    main()