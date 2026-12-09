import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "dataset_real" / "manifest.csv"

checked = 0
failed = []

def calculate_sha256(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()

with MANIFEST.open("r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        path = ROOT / row["relative_path"]

        if not path.exists():
            failed.append((row["filename"], "FILE_NOT_FOUND"))
            continue

        actual_hash = calculate_sha256(path)

        if actual_hash != row["sha256"]:
            failed.append((row["filename"], "HASH_MISMATCH"))

        checked += 1

print(f"File diperiksa: {checked}")
print(f"File bermasalah: {len(failed)}")

if failed:
    for filename, error in failed:
        print(f"{filename}: {error}")
else:
    print("VALIDASI BERHASIL: Semua hash cocok.")
