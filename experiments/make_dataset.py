"""Membuat dataset uji (reproducible, seed=2026): 4 tipe x 5 ukuran = 20 file + manifest.csv"""
import csv, hashlib, pathlib, random, json
import numpy as np

OUT = pathlib.Path(__file__).parent.parent / "dataset"
SIZES = {"1KB": 1024, "10KB": 10*1024, "100KB": 100*1024, "1MB": 1024**2, "10MB": 10*1024**2}
rng = random.Random(2026); nrng = np.random.default_rng(2026)
WORDS = ("data keamanan enkripsi kunci publik privat cloud penyimpanan berkas pengguna server algoritma "
         "autentikasi integritas kerahasiaan jaringan sistem informasi laporan transaksi dokumen akses").split()

def gen_txt(n):
    out, size = [], 0
    while size < n:
        line = " ".join(rng.choices(WORDS, k=rng.randint(6, 14))).capitalize() + ".\n"
        out.append(line); size += len(line)
    return "".join(out).encode()[:n]

def gen_csv(n):
    rows, size, i = ["id,nama,saldo,tanggal,status\n"], 0, 0
    while size < n:
        i += 1
        r = f"{i},user{rng.randint(1,9999)},{rng.randint(0,10**7)}.{rng.randint(0,99):02d},2026-{rng.randint(1,12):02d}-{rng.randint(1,28):02d},{rng.choice(['aktif','nonaktif','tunda'])}\n"
        rows.append(r); size += len(r)
    return "".join(rows).encode()[:n]

def gen_log(n):
    out, size = [], 0
    while size < n:
        l = json.dumps({"ts": 1790000000 + len(out), "lvl": rng.choice(["INFO", "WARN", "ERROR"]),
                        "ip": f"10.0.{rng.randint(0,255)}.{rng.randint(1,254)}", "msg": rng.choice(WORDS)}) + "\n"
        out.append(l); size += len(l)
    return "".join(out).encode()[:n]

def gen_bin(n):  # mewakili berkas terkompresi/biner (zip, jpg, mp4): entropi tinggi
    return nrng.bytes(n)

GEN = {"txt": gen_txt, "csv": gen_csv, "log": gen_log, "bin": gen_bin}
if __name__ == "__main__":
    OUT.mkdir(exist_ok=True); rows = []
    for t, g in GEN.items():
        for label, n in SIZES.items():
            data = g(n); name = f"{t}_{label}.{t}"
            (OUT / name).write_bytes(data)
            rows.append([name, t, label, len(data), hashlib.sha256(data).hexdigest()])
    with open(OUT / "manifest.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["file", "type", "size_label", "size_bytes", "sha256"]); w.writerows(rows)
    print(len(rows), "file dibuat di", OUT)
