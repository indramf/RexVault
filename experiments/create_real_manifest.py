import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATASET_DIR = ROOT / "dataset_real"
OUTPUT = DATASET_DIR / "manifest.csv"

SOURCE = "https://github.com/domdomegg/sample-files"
LICENSE = "CC0 1.0 Universal"

def calculate_sha256(path):
    sha256 = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


rows = []

for path in sorted(DATASET_DIR.rglob("*")):
    if not path.is_file() or path == OUTPUT:
        continue

    rows.append({
        "filename": path.name,
        "format": path.suffix.lower().lstrip("."),
        "relative_path": path.relative_to(ROOT).as_posix(),
        "size_bytes": path.stat().st_size,
        "sha256": calculate_sha256(path),
        "source": SOURCE,
        "license": LICENSE,
    })

with OUTPUT.open("w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(file, fieldnames=[
        "filename",
        "format",
        "relative_path",
        "size_bytes",
        "sha256",
        "source",
        "license",
    ])

    writer.writeheader()
    writer.writerows(rows)

print(f"Manifest berhasil dibuat: {OUTPUT}")
print(f"Jumlah file: {len(rows)}")
