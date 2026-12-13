
import csv
import hashlib
import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

CSV_PATH = "data/passwords.csv"

argon = PasswordHasher()
errors = []
verified = 0

with open(CSV_PATH, "r", encoding="utf-8", newline="") as file:
    rows = list(csv.DictReader(file))

print(f"Nombre de lignes : {len(rows)}")

# Vérification du nombre de lignes
if len(rows) != 15:
    errors.append("Le fichier ne contient pas exactement 15 lignes.")

# Vérification des profils
profiles = {}
for row in rows:
    profiles[row["profile"]] = profiles.get(row["profile"], 0) + 1

print("Répartition des profils :", profiles)

if profiles != {"Faible": 5, "Moyen": 5, "Fort": 5}:
    errors.append("La répartition des profils est incorrecte.")

# Vérification des empreintes
for row in rows:
    password = row["password_demo"].encode("utf-8")

    # SHA-256 classique
    expected_sha256 = hashlib.sha256(password).hexdigest()
    if expected_sha256 != row["sha256"]:
        errors.append(f"Ligne {row['id']} : SHA-256 incorrect.")

    # SHA-256 avec sel
    salt = bytes.fromhex(row["salt"])
    expected_salted = hashlib.sha256(salt + password).hexdigest()
    if expected_salted != row["sha256_salted"]:
        errors.append(f"Ligne {row['id']} : SHA-256 salé incorrect.")

    # bcrypt
    try:
        if not bcrypt.checkpw(password, row["bcrypt_hash"].encode("utf-8")):
            errors.append(f"Ligne {row['id']} : bcrypt incorrect.")
    except ValueError:
        errors.append(f"Ligne {row['id']} : hash bcrypt invalide.")

    # Argon2id
    try:
        argon.verify(row["argon2id_hash"], password.decode("utf-8"))
    except (VerifyMismatchError, ValueError):
        errors.append(f"Ligne {row['id']} : Argon2id incorrect.")

if not errors:
    print("\nSUCCÈS : toutes les vérifications sont réussies.")
else:
    print("\nERREURS DÉTECTÉES :")
    for error in errors:
        print("-", error)

print(f"\nNombre d'erreurs : {len(errors)}")
