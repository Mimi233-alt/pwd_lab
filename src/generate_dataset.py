
import csv
import hashlib
import secrets
import os
import bcrypt

from argon2 import PasswordHasher


# ==========================================
# 1. CONFIGURATION
# ==========================================

OUTPUT_FILE = "data/passwords.csv"

password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1
)


# ==========================================
# 2. DATASET FICTIF
# ==========================================

PASSWORDS = [
    # Mots de passe faibles
    ("Faible", "labtest01"),
    ("Faible", "labtest02"),
    ("Faible", "passwordlab"),
    ("Faible", "test2026"),
    ("Faible", "bonjourlab"),

    # Mots de passe moyens
    ("Moyen", "LabTest2026"),
    ("Moyen", "PythonLab27"),
    ("Moyen", "ProjetCrypto8"),
    ("Moyen", "SecureLab42"),
    ("Moyen", "CryptoTest91"),

    # Mots de passe forts
    ("Fort", "Qx!7mP#2vL9"),
    ("Fort", "N8@kT4$zR2w"),
    ("Fort", "V6#pL9!xB3q"),
    ("Fort", "M2&yF7@cJ5n"),
    ("Fort", "H9!rW3%kD8s")
]


# ==========================================
# 3. FONCTIONS DE HACHAGE
# ==========================================

def sha256_hash(password):
    """Calcul SHA-256 sans sel."""
    return hashlib.sha256(
        password.encode("utf-8")
    ).hexdigest()


def sha256_salted(password, salt):
    """Calcul SHA-256 avec sel aléatoire."""
    return hashlib.sha256(
        salt + password.encode("utf-8")
    ).hexdigest()


def bcrypt_hash(password):
    """Calcul d'une empreinte bcrypt."""
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12)
    ).decode("utf-8")


def argon2_hash(password):
    """Calcul d'une empreinte Argon2id."""
    return password_hasher.hash(password)


# ==========================================
# 4. GENERATION DU DATASET
# ==========================================

def generate_dataset():

    os.makedirs("data", exist_ok=True)

    rows = []

    print("\n===== GENERATION DU DATASET =====\n")

    for index, (profile, password) in enumerate(
        PASSWORDS, start=1
    ):

        # Sel aléatoire de 16 octets
        salt = secrets.token_bytes(16)

        # Création de l'enregistrement
        row = {
            "id": index,
            "profile": profile,
            "password_demo": password,
            "length": len(password),

            "sha256": sha256_hash(password),

            "salt": salt.hex(),

            "sha256_salted": sha256_salted(
                password, salt
            ),

            "bcrypt_hash": bcrypt_hash(password),

            "argon2id_hash": argon2_hash(password)
        }

        rows.append(row)

        print(
            f"[OK] ID {index} | "
            f"Profil : {profile} | "
            f"Longueur : {len(password)}"
        )

    # ======================================
    # 5. EXPORTATION CSV
    # ======================================

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=rows[0].keys()
        )

        writer.writeheader()
        writer.writerows(rows)

    print("\n================================")
    print("DATASET CREE AVEC SUCCES !")
    print("================================")

    print("Fichier :", OUTPUT_FILE)
    print("Nombre d'exemples :", len(rows))
    print("Profils : 5 faibles, 5 moyens, 5 forts")


# ==========================================
# 6. EXECUTION PRINCIPALE
# ==========================================

if __name__ == "__main__":
    generate_dataset()
