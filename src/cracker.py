"""
cracker.py - Étape 3 : attaque par dictionnaire + recherche exhaustive (brute force).

Deux volets :

1) ATTAQUE PAR DICTIONNAIRE contre les 60 comptes de data/dataset.csv, sur les
   4 types d'empreintes (SHA-256 sans sel, SHA-256 avec sel, bcrypt, Argon2).
   -> mesure le taux de récupération (% de comptes cassés) par profil et par
      algorithme, et le nombre d'essais/seconde de chaque algorithme.

   Pour rester réaliste en temps : SHA-256 (rapide) est testé sur les 60
   comptes. bcrypt et Argon2 (volontairement lents) sont testés sur un
   échantillon de comptes (SAMPLE_PER_PROFILE), car tester 60 comptes avec un
   algorithme lent prendrait trop de temps - cette limite est à expliquer dans
   le rapport comme un choix méthodologique assumé.

2) RECHERCHE EXHAUSTIVE (brute force) sur deux espaces de mots de passe
   synthétiques de 4 caractères : 4 chiffres (10 000 combinaisons) et
   4 lettres minuscules (456 976 combinaisons). Testée sur les 4 algorithmes.
   SHA-256 va jusqu'au bout. bcrypt/Argon2 sont bornés par un budget de temps
   (BRUTE_TIME_BUDGET_SLOW) : on mesure alors les essais/seconde et le taux
   de couverture de l'espace, ce qui permet de montrer, chiffres à l'appui,
   qu'un brute force complet est impraticable contre ces algorithmes.

Sorties :
  - results/dictionary_results.csv
  - results/bruteforce_results.csv

Usage (depuis pwd_lab, venv activé) :
    python src\\cracker.py
"""
import csv
import hashlib
import itertools
import os
import string
import time

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

SAMPLE_PER_PROFILE = 3          # nb de comptes testés par profil pour bcrypt/Argon2
BRUTE_TIME_BUDGET_SLOW = 15     # secondes max de brute force pour bcrypt/Argon2
DEMO_TARGET_DIGITS = "7294"     # mot de passe synthétique pour le brute force (chiffres)
DEMO_TARGET_LETTERS = "qrst"    # mot de passe synthétique pour le brute force (lettres)

# Mêmes paramètres allégés que dans make_dataset.py, pour pouvoir vérifier
# les empreintes Argon2 sans attendre des heures sur un ordinateur portable.
ph = PasswordHasher(time_cost=2, memory_cost=8192, parallelism=1)


# ---------------------------------------------------------------- utilitaires
def sha256_nosalt(pwd):
    return hashlib.sha256(pwd.encode()).hexdigest()


def sha256_salted(pwd, salt):
    return hashlib.sha256(salt + pwd.encode()).hexdigest()


def check_bcrypt(pwd, target_hash):
    try:
        return bcrypt.checkpw(pwd.encode(), target_hash.encode())
    except ValueError:
        return False


def check_argon2(pwd, target_hash):
    try:
        return ph.verify(target_hash, pwd)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def load_dataset():
    path = os.path.join(DATA_DIR, "dataset.csv")
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_wordlist():
    path = os.path.join(DATA_DIR, "wordlist.txt")
    with open(path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def build_candidates(base_words):
    """Dictionnaire + règles de mutation simples (majuscule, suffixes usuels)."""
    suffixes = ["", "1", "12", "123", "2024", "2025", "2026", "!"]
    candidates = set()
    for w in base_words:
        for form in (w, w.capitalize(), w.upper()):
            for suf in suffixes:
                candidates.add(form + suf)
    return sorted(candidates)


# ---------------------------------------------------------------- attaque dico
def try_candidates(candidates, matches_fn, progress_every=None, label=""):
    """Essaie chaque candidat jusqu'au premier match. Retourne
    (trouvé, mdp, essais, temps_s)."""
    start = time.perf_counter()
    for i, cand in enumerate(candidates, start=1):
        if matches_fn(cand):
            return True, cand, i, time.perf_counter() - start
        if progress_every and i % progress_every == 0:
            print(f"    ... {label} : {i}/{len(candidates)} essais "
                  f"({time.perf_counter() - start:.1f}s écoulées)")
    return False, None, len(candidates), time.perf_counter() - start


def dictionary_attack(dataset, candidates):
    rows = []
    by_profile = {}
    for row in dataset:
        by_profile.setdefault(row["profile"], []).append(row)

    # Échantillon pour bcrypt/Argon2 : N comptes par profil
    sample_users = set()
    for profile, users in by_profile.items():
        for u in users[:SAMPLE_PER_PROFILE]:
            sample_users.add(u["user"])

    for row in dataset:
        user, profile = row["user"], row["profile"]
        salt = bytes.fromhex(row["salt_hex"])

        # SHA-256 sans sel et avec sel : testés pour tout le monde (rapide)
        for algo, matches in [
            ("sha256_nosalt", lambda c: sha256_nosalt(c) == row["sha256_nosalt"]),
            ("sha256_salted", lambda c: sha256_salted(c, salt) == row["sha256_salted"]),
        ]:
            found, pwd, attempts, elapsed = try_candidates(candidates, matches)
            rows.append(make_row(user, profile, algo, found, pwd, attempts, elapsed))

        # bcrypt et Argon2 : seulement sur l'échantillon (lents)
        if user in sample_users:
            for algo, matches in [
                ("bcrypt", lambda c: check_bcrypt(c, row["bcrypt"])),
                ("argon2", lambda c: check_argon2(c, row["argon2"])),
            ]:
                found, pwd, attempts, elapsed = try_candidates(
                    candidates, matches, progress_every=100, label=f"{user}/{algo}")
                rows.append(make_row(user, profile, algo, found, pwd, attempts, elapsed))
            print(f"  échantillon lent traité : {user} ({profile})")

    return rows


def make_row(user, profile, algo, found, pwd, attempts, elapsed):
    rate = attempts / elapsed if elapsed > 0 else float("inf")
    return {
        "user": user, "profile": profile, "hash_type": algo,
        "cracked": found, "password_found": pwd or "",
        "attempts": attempts, "time_s": round(elapsed, 4),
        "attempts_per_sec": round(rate, 1),
    }


# ---------------------------------------------------------------- brute force
def brute_force(charset, length, hash_type, matches_fn, time_budget=None):
    space_size = len(charset) ** length
    start = time.perf_counter()
    attempts = 0
    found, pwd = False, None
    for combo in itertools.product(charset, repeat=length):
        cand = "".join(combo)
        attempts += 1
        if matches_fn(cand):
            found, pwd = True, cand
            break
        if time_budget and (time.perf_counter() - start) > time_budget:
            break
    elapsed = time.perf_counter() - start
    rate = attempts / elapsed if elapsed > 0 else float("inf")
    coverage = 100 * attempts / space_size
    return {
        "hash_type": hash_type, "charset": charset_name(charset), "length": length,
        "space_size": space_size, "cracked": found, "password_found": pwd or "",
        "attempts": attempts, "time_s": round(elapsed, 4),
        "attempts_per_sec": round(rate, 1), "coverage_percent": round(coverage, 4),
    }


def charset_name(charset):
    return "digits" if charset == string.digits else "lowercase"


def run_bruteforce():
    digits, letters = string.digits, string.ascii_lowercase

    target_digits_salt = b"\x00" * 16  # sel fixe pour la démo brute force
    h_sha_d = sha256_nosalt(DEMO_TARGET_DIGITS)
    h_sha_salt_d = sha256_salted(DEMO_TARGET_DIGITS, target_digits_salt)
    h_bcrypt_d = bcrypt.hashpw(DEMO_TARGET_DIGITS.encode(), bcrypt.gensalt(rounds=8)).decode()
    h_argon2_d = ph.hash(DEMO_TARGET_DIGITS)

    h_sha_l = sha256_nosalt(DEMO_TARGET_LETTERS)
    h_bcrypt_l = bcrypt.hashpw(DEMO_TARGET_LETTERS.encode(), bcrypt.gensalt(rounds=8)).decode()
    h_argon2_l = ph.hash(DEMO_TARGET_LETTERS)

    rows = []
    print("Brute force 4 chiffres / SHA-256 sans sel (exhaustif)...")
    rows.append(brute_force(digits, 4, "sha256_nosalt", lambda c: sha256_nosalt(c) == h_sha_d))
    print("Brute force 4 chiffres / SHA-256 avec sel (exhaustif)...")
    rows.append(brute_force(digits, 4, "sha256_salted",
                             lambda c: sha256_salted(c, target_digits_salt) == h_sha_salt_d))
    print("Brute force 4 lettres / SHA-256 sans sel (exhaustif)...")
    rows.append(brute_force(letters, 4, "sha256_nosalt", lambda c: sha256_nosalt(c) == h_sha_l))

    print(f"Brute force 4 chiffres / bcrypt (borné à {BRUTE_TIME_BUDGET_SLOW}s)...")
    rows.append(brute_force(digits, 4, "bcrypt", lambda c: check_bcrypt(c, h_bcrypt_d),
                             time_budget=BRUTE_TIME_BUDGET_SLOW))
    print(f"Brute force 4 lettres / bcrypt (borné à {BRUTE_TIME_BUDGET_SLOW}s)...")
    rows.append(brute_force(letters, 4, "bcrypt", lambda c: check_bcrypt(c, h_bcrypt_l),
                             time_budget=BRUTE_TIME_BUDGET_SLOW))

    print(f"Brute force 4 chiffres / Argon2 (borné à {BRUTE_TIME_BUDGET_SLOW}s)...")
    rows.append(brute_force(digits, 4, "argon2", lambda c: check_argon2(c, h_argon2_d),
                             time_budget=BRUTE_TIME_BUDGET_SLOW))
    print(f"Brute force 4 lettres / Argon2 (borné à {BRUTE_TIME_BUDGET_SLOW}s)...")
    rows.append(brute_force(letters, 4, "argon2", lambda c: check_argon2(c, h_argon2_l),
                             time_budget=BRUTE_TIME_BUDGET_SLOW))

    return rows


# ---------------------------------------------------------------- main
def write_csv(path, rows, fieldnames):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    dataset = load_dataset()
    words = load_wordlist()
    candidates = build_candidates(words)
    print(f"{len(candidates)} candidats générés depuis le dictionnaire.\n")

    print("=== Attaque par dictionnaire (peut prendre quelques minutes) ===")
    dict_rows = dictionary_attack(dataset, candidates)
    write_csv(
        os.path.join(RESULTS_DIR, "dictionary_results.csv"), dict_rows,
        ["user", "profile", "hash_type", "cracked", "password_found",
         "attempts", "time_s", "attempts_per_sec"],
    )

    print("\n=== Recherche exhaustive (brute force) ===")
    brute_rows = run_bruteforce()
    write_csv(
        os.path.join(RESULTS_DIR, "bruteforce_results.csv"), brute_rows,
        ["hash_type", "charset", "length", "space_size", "cracked",
         "password_found", "attempts", "time_s", "attempts_per_sec",
         "coverage_percent"],
    )

    print("\nRésultats écrits dans :")
    print(" -", os.path.join(RESULTS_DIR, "dictionary_results.csv"))
    print(" -", os.path.join(RESULTS_DIR, "bruteforce_results.csv"))


if __name__ == "__main__":
    main()