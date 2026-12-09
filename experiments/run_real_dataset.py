from __future__ import annotations

import csv
import hashlib
import json
import pathlib
import statistics
import sys
import time

# Lokasi proyek dan modul kriptografi
ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app"
DATASET_DIR = ROOT / "dataset_real"
MANIFEST = DATASET_DIR / "manifest.csv"
RESULTS_DIR = ROOT / "results"

sys.path.insert(0, str(APP))
import hybrid_crypto as hc


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reps_for(size: int) -> int:
    """Jumlah pengulangan berdasarkan ukuran file."""
    if size <= 100 * 1024:
        return 30
    elif size <= 10 * 1024 * 1024:
        return 7
    return 3


def benchmark_file(path: pathlib.Path, public_key, private_key):
    data = path.read_bytes()
    size = len(data)
    repetitions = reps_for(size)
    original_hash = sha256(data)

    encryption_times = []
    decryption_times = []

    encrypted = None

    # Benchmark enkripsi
    for _ in range(repetitions):
        start = time.perf_counter()
        encrypted = hc.encrypt(data, public_key)
        elapsed = time.perf_counter() - start
        encryption_times.append(elapsed)

    # Benchmark dekripsi
    for _ in range(repetitions):
        start = time.perf_counter()
        decrypted = hc.decrypt(encrypted, private_key)
        elapsed = time.perf_counter() - start
        decryption_times.append(elapsed)

        if sha256(decrypted) != original_hash:
            raise RuntimeError(
                f"Integritas gagal pada file: {path.name}"
            )

    encrypted_size = len(encrypted)

    enc_median = statistics.median(encryption_times)
    dec_median = statistics.median(decryption_times)

    enc_std = statistics.pstdev(encryption_times)
    dec_std = statistics.pstdev(decryption_times)

    # Konversi throughput ke MiB/s
    mib = size / (1024 * 1024)

    enc_throughput = (
        mib / enc_median if enc_median > 0 else 0
    )
    dec_throughput = (
        mib / dec_median if dec_median > 0 else 0
    )

    return {
        "filename": path.name,
        "format": path.suffix.lower().lstrip("."),
        "size_bytes": size,
        "encrypted_size_bytes": encrypted_size,
        "overhead_bytes": encrypted_size - size,
        "repetitions": repetitions,
        "encryption_median_ms": round(enc_median * 1000, 6),
        "encryption_std_ms": round(enc_std * 1000, 6),
        "decryption_median_ms": round(dec_median * 1000, 6),
        "decryption_std_ms": round(dec_std * 1000, 6),
        "encryption_throughput_mib_s": round(enc_throughput, 6),
        "decryption_throughput_mib_s": round(dec_throughput, 6),
        "integrity_ok": True,
        "sha256_original": original_hash,
        "sha256_decrypted": sha256(decrypted),
    }


def main():
    if not MANIFEST.exists():
        raise FileNotFoundError(
            f"Manifest tidak ditemukan: {MANIFEST}"
        )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # Membuat pasangan kunci khusus eksperimen E8
    print("Membuat pasangan kunci RSA 2048-bit...")
    key_start = time.perf_counter()
    private_key = hc.generate_rsa_keypair(2048)
    public_key = private_key.public_key()
    keygen_time = time.perf_counter() - key_start

    results = []

    with MANIFEST.open(
        "r", newline="", encoding="utf-8"
    ) as file:
        reader = csv.DictReader(file)

        for row in reader:
            relative_path = pathlib.Path(row["relative_path"])
            path = ROOT / relative_path

            if not path.is_file():
                raise FileNotFoundError(
                    f"File dataset tidak ditemukan: {path}"
                )

            print(f"Menguji: {row['filename']}")

            result = benchmark_file(
                path,
                public_key,
                private_key
            )

            results.append(result)

            print(
                f"  Ukuran: {result['size_bytes']:,} byte | "
                f"Enkripsi: {result['encryption_median_ms']:.4f} ms | "
                f"Dekripsi: {result['decryption_median_ms']:.4f} ms | "
                f"Integritas: OK"
            )

    # Simpan hasil CSV
    csv_path = RESULTS_DIR / "e8_real_dataset_performance.csv"

    fieldnames = list(results[0].keys())

    with csv_path.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )
        writer.writeheader()
        writer.writerows(results)

    # Ringkasan hasil
    summary = {
        "experiment": "E8 - Public Real Sample Dataset",
        "algorithm": "AES-256-GCM + RSA-OAEP SHA-256",
        "rsa_key_size_bits": 2048,
        "rsa_key_generation_time_ms": round(
            keygen_time * 1000, 6
        ),
        "total_files": len(results),
        "total_original_size_bytes": sum(
            item["size_bytes"] for item in results
        ),
        "total_encrypted_size_bytes": sum(
            item["encrypted_size_bytes"] for item in results
        ),
        "total_overhead_bytes": sum(
            item["overhead_bytes"] for item in results
        ),
        "all_integrity_ok": all(
            item["integrity_ok"] for item in results
        ),
        "dataset_source": (
            "https://github.com/domdomegg/sample-files"
        ),
        "dataset_license": "CC0 1.0 Universal",
        "results": results,
    }

    json_path = RESULTS_DIR / "e8_real_dataset_summary.json"

    with json_path.open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(
            summary,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\n========== HASIL E8 ==========")
    print(f"Jumlah file       : {len(results)}")
    print(f"Total ukuran      : {summary['total_original_size_bytes']:,} byte")
    print(f"Total overhead    : {summary['total_overhead_bytes']:,} byte")
    print(f"Semua integritas  : {summary['all_integrity_ok']}")
    print(f"Waktu keygen      : {keygen_time * 1000:.4f} ms")
    print(f"\nCSV  : {csv_path}")
    print(f"JSON : {json_path}")


if __name__ == "__main__":
    main()
