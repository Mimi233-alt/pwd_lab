
import csv
import hashlib
import time
from pathlib import Path

DATA = Path("data/passwords.csv")
WORDLIST = Path("data/wordlist.txt")
OUTPUT = Path("results/dictionary_results.csv")

def load_passwords():
    with DATA.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))

def load_wordlist():
    with WORDLIST.open(encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]

def dictionary_test(row, words):
    salt = bytes.fromhex(row["salt"])
    start = time.perf_counter()

    found = None
    attempts = 0

    for candidate in words:
        attempts += 1
        raw = candidate.encode("utf-8")

        if hashlib.sha256(raw).hexdigest() == row["sha256"]:
            found = candidate
            break

    sha_time = time.perf_counter() - start

    start = time.perf_counter()
    salted_found = None
    salted_attempts = 0

    for candidate in words:
        salted_attempts += 1
        raw = candidate.encode("utf-8")

        if hashlib.sha256(salt + raw).hexdigest() == row["sha256_salted"]:
            salted_found = candidate
            break

    salted_time = time.perf_counter() - start

    return {
        "id": row["id"],
        "profile": row["profile"],
        "sha256_found": found is not None,
        "sha256_attempts": attempts if found else len(words),
        "sha256_time": round(sha_time, 6),
        "salted_found": salted_found is not None,
        "salted_attempts": salted_attempts if salted_found else len(words),
        "salted_time": round(salted_time, 6),
    }

def main():
    rows = load_passwords()
    words = load_wordlist()

    results = [dictionary_test(row, words) for row in rows]

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)

    sha_recovered = sum(r["sha256_found"] for r in results)
    salted_recovered = sum(r["salted_found"] for r in results)

    print("=== RÉSULTATS DE L'ATTAQUE PAR DICTIONNAIRE ===")
    print(f"Nombre de mots de passe : {len(rows)}")
    print(f"Candidats dans la wordlist : {len(words)}")
    print(f"SHA-256 récupérés : {sha_recovered}/{len(rows)}")
    print(f"SHA-256 avec sel récupérés : {salted_recovered}/{len(rows)}")
    print(f"Résultats enregistrés dans : {OUTPUT}")

if __name__ == "__main__":
    main()
