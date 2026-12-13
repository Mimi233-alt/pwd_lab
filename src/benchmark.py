
import csv
import hashlib
import os
import time
from pathlib import Path

import bcrypt
from argon2 import PasswordHasher

DATA = Path("data/passwords.csv")
OUTPUT = Path("results/benchmark_results.csv")

argon = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1
)

REPEATS = 3

def sha256_hash(password):
    return hashlib.sha256(password).hexdigest()

def salted_hash(password):
    salt = os.urandom(16)
    digest = hashlib.sha256(salt + password).hexdigest()
    return salt, digest

def benchmark_algorithm(name, passwords, create_hash, verify_hash):
    creation_times = []
    verification_times = []

    for password in passwords:
        # Mesurer la création
        start = time.perf_counter()
        for _ in range(REPEATS):
            stored = create_hash(password)
        creation_times.append(
            (time.perf_counter() - start) / REPEATS
        )

        # Préparer une empreinte pour la vérification
        stored = create_hash(password)

        # Mesurer la vérification
        start = time.perf_counter()
        for _ in range(REPEATS):
            if not verify_hash(password, stored):
                raise RuntimeError(f"Échec de vérification : {name}")
        verification_times.append(
            (time.perf_counter() - start) / REPEATS
        )

    avg_creation = sum(creation_times) / len(creation_times)
    avg_verification = sum(verification_times) / len(verification_times)

    return {
        "algorithm": name,
        "avg_creation_ms": round(avg_creation * 1000, 3),
        "avg_verification_ms": round(avg_verification * 1000, 3),
        "hashes_per_second": round(1 / avg_creation, 2),
    }

def main():
    with DATA.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    passwords = [
        row["password_demo"].encode("utf-8")
        for row in rows
    ]

    algorithms = [
        (
            "SHA-256",
            sha256_hash,
            lambda p, h: sha256_hash(p) == h
        ),
        (
            "SHA-256 + Salt",
            salted_hash,
            lambda p, h: hashlib.sha256(h[0] + p).hexdigest() == h[1]
        ),
        (
            "bcrypt",
            lambda p: bcrypt.hashpw(p, bcrypt.gensalt(rounds=12)),
            lambda p, h: bcrypt.checkpw(p, h)
        ),
        (
            "Argon2id",
            lambda p: argon.hash(p.decode("utf-8")),
            lambda p, h: argon.verify(h, p.decode("utf-8"))
        )
    ]

    results = []

    for name, create_fn, verify_fn in algorithms:
        print(f"Benchmark en cours : {name} ...")
        result = benchmark_algorithm(
            name, passwords, create_fn, verify_fn
        )
        results.append(result)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)

    print("\n=== COMPARAISON DES ALGORITHMES ===")
    for result in results:
        print(result)

    print(f"\nRésultats enregistrés dans : {OUTPUT}")

if __name__ == "__main__":
    main()
