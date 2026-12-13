"""
make_dataset.py - Étape 2 : création de la base fictive de mots de passe.
"""
import csv
import hashlib
import os
import random
import string

import bcrypt
from argon2 import PasswordHasher

# Graine fixe : la base est reproductible (utile pour le rapport et le README)
rng = random.Random(42)

N_PER_PROFILE = 20          # nombre d'utilisateurs par profil
BCRYPT_ROUNDS = 8           # coût bcrypt réduit pour un labo (toujours net. + lent que SHA-256)
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")

WEAK_POOL = [
    "123456", "password", "12345678", "qwerty", "azerty", "111111",
    "123123", "admin", "welcome", "letmein", "iloveyou", "abc123",
    "motdepasse", "000000", "casablanca", "marwa2024", "football",
    "monkey", "dragon", "soleil",
]

WORDS = [
    "casablanca", "maroc", "soleil", "football", "ordinateur", "securite",
    "cyber", "hacker", "atlas", "rabat", "marrakech", "tanger", "etudiant",
    "ingenieur", "emsi", "python", "linux", "reseau", "cloud", "docker",
]


def weak_password(i):
    return WEAK_POOL[i % len(WEAK_POOL)]


def medium_password():
    word = rng.choice(WORDS).capitalize()
    digits = "".join(rng.choice(string.digits) for _ in range(rng.randint(2, 4)))
    return word + digits


def strong_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%&*?"
    return "".join(rng.choice(alphabet) for _ in range(12))


# Paramètres Argon2 réduits pour un labo pédagogique (par défaut : 64 Mo de mémoire,
# beaucoup trop lent sur un ordinateur portable). À mentionner dans le rapport.
ph = PasswordHasher(time_cost=2, memory_cost=8192, parallelism=1)


def sha256_nosalt(pwd):
    return hashlib.sha256(pwd.encode()).hexdigest()


def sha256_salted(pwd, salt):
    return hashlib.sha256(salt + pwd.encode()).hexdigest()


def make_bcrypt(pwd):
    return bcrypt.hashpw(pwd.encode(), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode()


def make_argon2(pwd):
    return ph.hash(pwd)


def main():
    os.makedirs(DATA_DIR, exist_ok=True)

    users = []
    for i in range(N_PER_PROFILE):
        users.append(("faible", weak_password(i)))
    for _ in range(N_PER_PROFILE):
        users.append(("moyen", medium_password()))
    for _ in range(N_PER_PROFILE):
        users.append(("fort", strong_password()))

    path = os.path.join(DATA_DIR, "dataset.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["user", "profile", "password", "sha256_nosalt",
                    "salt_hex", "sha256_salted", "bcrypt", "argon2"])
        for n, (profile, pwd) in enumerate(users, start=1):
            salt = rng.randbytes(16)
            w.writerow([
                f"user{n:03d}", profile, pwd,
                sha256_nosalt(pwd),
                salt.hex(), sha256_salted(pwd, salt),
                make_bcrypt(pwd), make_argon2(pwd),
            ])
            print(f"[{n}/{len(users)}] {profile:<6} haché")

    wl = os.path.join(DATA_DIR, "wordlist.txt")
    with open(wl, "w", encoding="utf-8") as f:
        for word in sorted(set(WEAK_POOL + WORDS)):
            f.write(word + "\n")

    print(f"\nBase créée : {os.path.abspath(path)}")
    print(f"Dictionnaire : {os.path.abspath(wl)}")


if __name__ == "__main__":
    main()