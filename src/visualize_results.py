
import csv
from pathlib import Path
import matplotlib.pyplot as plt

BENCHMARK = Path("results/benchmark_results.csv")
DICTIONARY = Path("results/dictionary_results.csv")
OUTPUT = Path("results/figures")

OUTPUT.mkdir(parents=True, exist_ok=True)

def read_csv(path):
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))

# Graphique 1 : temps de création
data = read_csv(BENCHMARK)
names = [r["algorithm"] for r in data]
creation = [float(r["avg_creation_ms"]) for r in data]

plt.figure(figsize=(9, 5))
plt.bar(names, creation)
plt.yscale("log")
plt.ylabel("Temps moyen (ms, échelle logarithmique)")
plt.title("Comparaison du temps de création des empreintes")
plt.xticks(rotation=15)
plt.tight_layout()
plt.savefig(OUTPUT / "creation_time.png", dpi=300)
plt.close()

# Graphique 2 : temps de vérification
verification = [float(r["avg_verification_ms"]) for r in data]

plt.figure(figsize=(9, 5))
plt.bar(names, verification)
plt.yscale("log")
plt.ylabel("Temps moyen (ms, échelle logarithmique)")
plt.title("Comparaison du temps de vérification")
plt.xticks(rotation=15)
plt.tight_layout()
plt.savefig(OUTPUT / "verification_time.png", dpi=300)
plt.close()

# Graphique 3 : taux de récupération par profil
dictionary = read_csv(DICTIONARY)
profiles = ["Faible", "Moyen", "Fort"]

rates = []
for profile in profiles:
    selected = [r for r in dictionary if r["profile"] == profile]
    recovered = sum(r["sha256_found"] == "True" for r in selected)
    rates.append(100 * recovered / len(selected) if selected else 0)

plt.figure(figsize=(8, 5))
plt.bar(profiles, rates)
plt.ylim(0, 100)
plt.ylabel("Taux de récupération (%)")
plt.title("Efficacité de l'attaque par dictionnaire")
plt.tight_layout()
plt.savefig(OUTPUT / "recovery_rate.png", dpi=300)
plt.close()

print("Graphiques créés avec succès :")
for filename in [
    "creation_time.png",
    "verification_time.png",
    "recovery_rate.png"
]:
    print(OUTPUT / filename)
