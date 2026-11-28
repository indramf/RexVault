"""
run_experiments.py - seluruh eksperimen untuk laporan.
Output: results/*.csv, results/summary.json.
Grafik dibuat terpisah menggunakan generate_figures.py.
"""
import csv, hashlib, json, math, os, pathlib, statistics as st, struct, sys, tempfile, time, platform
import numpy as np
from cryptography.hazmat.primitives import hashes, hmac, padding as sympad
from cryptography.hazmat.primitives.asymmetric import padding as apad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "app")); sys.path.insert(0, str(ROOT / "experiments"))
import hybrid_crypto as hc
from make_dataset import GEN

RES = ROOT / "results"; FIG = RES / "figures"; DS = ROOT / "dataset"
RES.mkdir(exist_ok=True); FIG.mkdir(exist_ok=True)
T = time.perf_counter
SUMMARY = {}

def bench(fn, reps):
    ts = []
    for _ in range(reps):
        t0 = T(); fn(); ts.append(T() - t0)
    return {"median": st.median(ts), "mean": st.mean(ts), "std": st.pstdev(ts), "min": min(ts)}

def reps_for(n):
    return 30 if n <= 100 * 1024 else 15 if n <= 1024**2 else 7 if n <= 10 * 1024**2 else 3

def write_csv(name, header, rows):
    with open(RES / name, "w", newline="") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)

SUMMARY["environment"] = {
    "python": platform.python_version(), "platform": platform.platform(),
    "cpu_count": os.cpu_count(), "cryptography": __import__("cryptography").__version__,
    "date": time.strftime("%Y-%m-%d")}
print("ENV", SUMMARY["environment"])

KEY = hc.generate_rsa_keypair(2048); PUB = KEY.public_key()
OAEP = hc._oaep()

# ================================================= E1: performa pada dataset
print("E1 performa dataset ...")
rows, e1 = [], []
for f in sorted(DS.glob("*.*")):
    if f.name == "manifest.csv": continue
    data = f.read_bytes(); n = len(data); r = reps_for(n)
    blob = hc.encrypt(data, PUB)
    ok = hashlib.sha256(hc.decrypt(blob, KEY)).digest() == hashlib.sha256(data).digest()
    be = bench(lambda: hc.encrypt(data, PUB), r); bd = bench(lambda: hc.decrypt(blob, KEY), r)
    mb = n / 1024**2
    rows.append([f.name, f.suffix[1:], n, len(blob), len(blob) - n, round(100 * (len(blob) - n) / n, 3), r,
                 round(be["median"] * 1e3, 4), round(be["std"] * 1e3, 4), round(bd["median"] * 1e3, 4), round(bd["std"] * 1e3, 4),
                 round(mb / be["median"], 2), round(mb / bd["median"], 2), ok])
    e1.append(rows[-1]); print("  ", f.name, rows[-1][7:10], ok)
write_csv("e1_dataset_performance.csv",
          ["file", "type", "size_bytes", "enc_size_bytes", "overhead_bytes", "overhead_pct", "reps",
           "enc_ms_median", "enc_ms_std", "dec_ms_median", "dec_ms_std", "enc_MBps", "dec_MBps", "integrity_ok"], rows)
SUMMARY["e1_all_integrity_ok"] = all(r[-1] for r in rows); SUMMARY["e1_files"] = len(rows)

# ================================================= E2: skalabilitas 50 & 100 MB
print("E2 skalabilitas ...")
rows2 = []
for mb in (1, 10, 50, 100):
    data = GEN["bin"](mb * 1024**2); n = len(data); blob = hc.encrypt(data, PUB)
    be = bench(lambda: hc.encrypt(data, PUB), 3); bd = bench(lambda: hc.decrypt(blob, KEY), 3)
    rows2.append([mb, round(be["median"] * 1e3, 2), round(bd["median"] * 1e3, 2),
                  round(mb / be["median"], 1), round(mb / bd["median"], 1)]); print("  ", rows2[-1])
    del data, blob
write_csv("e2_scalability.csv", ["size_MB", "enc_ms", "dec_ms", "enc_MBps", "dec_MBps"], rows2)

# ================================================= E3: pembanding (baseline)
print("E3 baseline ...")
SYM = AESGCM.generate_key(256)
def enc_aesgcm_only(d):
    iv = os.urandom(12); return iv + AESGCM(SYM).encrypt(iv, d, None)
def dec_aesgcm_only(b): return AESGCM(SYM).decrypt(b[:12], b[12:], None)

def enc_cbc_hmac_hybrid(d):
    k = os.urandom(64); ek, mk = k[:32], k[32:]
    wrapped = PUB.encrypt(k, OAEP); iv = os.urandom(16)
    p = sympad.PKCS7(128).padder(); pd = p.update(d) + p.finalize()
    e = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor(); ct = e.update(pd) + e.finalize()
    h = hmac.HMAC(mk, hashes.SHA256()); h.update(wrapped + iv + ct)
    return struct.pack(">H", len(wrapped)) + wrapped + iv + ct + h.finalize()
def dec_cbc_hmac_hybrid(b):
    (L,) = struct.unpack(">H", b[:2]); wrapped = b[2:2 + L]; k = KEY.decrypt(wrapped, OAEP); ek, mk = k[:32], k[32:]
    iv = b[2 + L:18 + L]; ct = b[18 + L:-32]; tag = b[-32:]
    h = hmac.HMAC(mk, hashes.SHA256()); h.update(b[2:-32]); h.verify(tag)
    dd = Cipher(algorithms.AES(ek), modes.CBC(iv)).decryptor(); pd = dd.update(ct) + dd.finalize()
    u = sympad.PKCS7(128).unpadder(); return u.update(pd) + u.finalize()

CH = 2048 // 8 - 2 * 32 - 2  # 190 byte per blok RSA-OAEP-SHA256
def enc_rsa_only(d):
    return b"".join(PUB.encrypt(d[i:i + CH], OAEP) for i in range(0, len(d), CH))
def dec_rsa_only(b):
    return b"".join(KEY.decrypt(b[i:i + 256], OAEP) for i in range(0, len(b), 256))

schemes = {
    "Hybrid AES-256-GCM + RSA-OAEP (usulan)": (lambda d: hc.encrypt(d, PUB), lambda b: hc.decrypt(b, KEY)),
    "AES-256-GCM saja (kunci pra-bagi)": (enc_aesgcm_only, dec_aesgcm_only),
    "Hybrid AES-256-CBC+HMAC + RSA-OAEP": (enc_cbc_hmac_hybrid, dec_cbc_hmac_hybrid),
    "RSA-OAEP saja (per blok 190 B)": (enc_rsa_only, dec_rsa_only),
}
base_sizes = {"1KB": 1024, "10KB": 10 * 1024, "100KB": 100 * 1024, "1MB": 1024**2, "10MB": 10 * 1024**2}
rows3, base = [], {}
for sname, (E, D) in schemes.items():
    for label, n in base_sizes.items():
        if "RSA-OAEP saja" in sname and n > 1024**2: continue  # terlalu lambat (>1 menit)
        data = GEN["bin"](n); blob = E(data); assert D(blob) == data
        r = 5 if "RSA-OAEP saja" in sname and n >= 1024**2 else (20 if n <= 100 * 1024 else 7)
        if "RSA-OAEP saja" in sname and n == 1024**2: r = 2
        be = bench(lambda: E(data), r); bd = bench(lambda: D(blob), r)
        rows3.append([sname, label, n, len(blob), round(100 * (len(blob) - n) / n, 2),
                      round(be["median"] * 1e3, 3), round(bd["median"] * 1e3, 3), r])
        base[(sname, label)] = rows3[-1]; print("  ", sname[:28], label, rows3[-1][5:7])
write_csv("e3_baseline_comparison.csv",
          ["scheme", "size", "size_bytes", "enc_size_bytes", "expansion_pct", "enc_ms", "dec_ms", "reps"], rows3)
# ekstrapolasi RSA-only 10 MB (linear terhadap jumlah blok) dari titik 1 MB
r1 = base[("RSA-OAEP saja (per blok 190 B)", "1MB")]
SUMMARY["rsa_only_10MB_est_enc_s"] = round(r1[5] * 10 / 1e3, 1); SUMMARY["rsa_only_10MB_est_dec_s"] = round(r1[6] * 10 / 1e3, 1)

# ================================================= E4: ukuran kunci RSA
print("E4 ukuran kunci RSA ...")
rows4 = []; data1m = GEN["bin"](1024**2)
for bits, kreps in ((2048, 20), (3072, 10), (4096, 5)):
    kt = []
    for _ in range(kreps):
        t0 = T(); k = hc.generate_rsa_keypair(bits); kt.append(T() - t0)
    pub = k.public_key(); aes = os.urandom(32); w = pub.encrypt(aes, OAEP)
    bw = bench(lambda: pub.encrypt(aes, OAEP), 200); bu = bench(lambda: k.decrypt(w, OAEP), 200)
    blob = hc.encrypt(data1m, pub); be = bench(lambda: hc.encrypt(data1m, pub), 10); bd = bench(lambda: hc.decrypt(blob, k), 10)
    rows4.append([bits, kreps, round(st.median(kt), 4), round(bw["median"] * 1e3, 4), round(bu["median"] * 1e3, 4),
                  hc.container_overhead(bits), round(be["median"] * 1e3, 3), round(bd["median"] * 1e3, 3)]); print("  ", rows4[-1])
write_csv("e4_rsa_keysize.csv", ["rsa_bits", "keygen_reps", "keygen_s_median", "wrap_ms", "unwrap_ms",
                                 "overhead_bytes", "enc_1MB_ms", "dec_1MB_ms"], rows4)

# ================================================= E5: keamanan
print("E5 keamanan ...")
rng = np.random.default_rng(7)
plain = os.urandom(4096) + b"dokumen rahasia " * 100
blob = hc.encrypt(plain, PUB); L = len(blob)
hdr_end = 6 + 256; ct_end = L - 16
regions = {"magic (4 B)": (0, 4), "panjang kunci (2 B)": (4, 6), "wrapped key RSA (256 B)": (6, hdr_end),
           "IV (12 B)": (hdr_end, hdr_end + 12), "ciphertext": (hdr_end + 12, ct_end), "tag GCM (16 B)": (ct_end, L)}
N = 1000; rows5 = []
for rname, (a, b) in regions.items():
    det = 0
    for _ in range(N):
        pos = int(rng.integers(a, b)); bit = 1 << int(rng.integers(0, 8))
        bad = bytearray(blob); bad[pos] ^= bit
        try: hc.decrypt(bytes(bad), KEY)
        except hc.DecryptionError: det += 1
    rows5.append([f"flip 1 bit: {rname}", N, det, round(100 * det / N, 2)])
# kunci salah
det = 0
for _ in range(100):
    other = hc.generate_rsa_keypair(2048)
    try: hc.decrypt(blob, other)
    except hc.DecryptionError: det += 1
rows5.append(["kunci privat salah", 100, det, 100 * det / 100])
# pemotongan
det = 0; cuts = [int(c) for c in rng.integers(1, L, 500)]
for c in cuts:
    try: hc.decrypt(blob[:c], KEY)
    except hc.DecryptionError: det += 1
rows5.append(["pemotongan (truncation)", 500, det, round(100 * det / 500, 2)])
# penukaran header antar file (swap wrapped key dgn file lain, kunci sama)
blob2 = hc.encrypt(b"file lain" * 50, PUB); h2 = blob2[:hdr_end]
mix = h2 + blob[hdr_end:]; det = 0
try: hc.decrypt(mix, KEY)
except hc.DecryptionError: det = 1
rows5.append(["tukar header antar file", 1, det, 100.0 * det])
write_csv("e5_tamper_detection.csv", ["skenario", "percobaan", "terdeteksi", "persen"], rows5)
SUMMARY["e5_all_detected"] = all(r[2] == r[1] for r in rows5)

# keunikan IV & nonce
M = 1_000_000
ivs = np.frombuffer(os.urandom(12 * M), dtype=np.uint8).reshape(M, 12)
uniq = len({bytes(x) for x in ivs})
SUMMARY["iv_test"] = {"samples": M, "unique": uniq, "collisions": M - uniq,
                      "birthday_p_approx": M * (M - 1) / 2 / 2**96}
# probabilistik: dua enkripsi file sama -> jarak Hamming ~50%
fx = open(DS / "txt_100KB.txt", "rb").read(); b1 = hc.encrypt(fx, PUB); b2 = hc.encrypt(fx, PUB)
off = 6 + 256 + 12
x = np.frombuffer(b1[off:], dtype=np.uint8) ^ np.frombuffer(b2[off:], dtype=np.uint8)
SUMMARY["ciphertext_hamming_pct_same_plaintext"] = round(100 * int(np.unpackbits(x).sum()) / (len(x) * 8), 3)

def entropy(b):
    c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256).astype(float); p = c[c > 0] / c.sum()
    return float(-(p * np.log2(p)).sum())
def chi2(b):
    c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256).astype(float); e = len(b) / 256
    return float(((c - e) ** 2 / e).sum())
rows6 = []
for t in ("txt", "csv", "log", "bin"):
    d = (DS / f"{t}_1MB.{t}").read_bytes(); ct = hc.encrypt(d, PUB)[6 + 256 + 12:]
    rows6.append([t, round(entropy(d), 4), round(entropy(ct), 4), round(chi2(d), 1), round(chi2(ct), 1)])
write_csv("e6_entropy.csv", ["type_1MB", "entropy_plain_bpb", "entropy_cipher_bpb", "chi2_plain", "chi2_cipher"], rows6)
SUMMARY["chi2_critical_255df_p05"] = 293.25

# ================================================= E7: integrasi server Flask
print("E7 integrasi server ...")
tmp = tempfile.mkdtemp(); os.environ["HCS_DATA"] = tmp; os.environ["HCS_SECRET"] = "test"
import server
cl = server.app.test_client(); cl2 = server.app.test_client()
pem = hc.public_key_to_pem(KEY).decode()
assert cl.post("/api/register", json={"username": "alice", "password": "password123", "public_key": pem}).status_code == 200
assert cl.post("/api/register", json={"username": "alice", "password": "password123", "public_key": pem}).status_code == 409
assert cl.post("/api/register", json={"username": "bob", "password": "short", "public_key": pem}).status_code == 400
weak = hc.public_key_to_pem(hc.generate_rsa_keypair(1024)).decode()
weak_rejected = cl.post("/api/register", json={"username": "weak", "password": "password123", "public_key": weak}).status_code == 400
cl2.post("/api/register", json={"username": "carol", "password": "password123", "public_key": pem})
checks = {"unauth_upload_401": cl2.post("/api/files").status_code == 401,
          "wrong_password_401": cl.post("/api/login", json={"username": "alice", "password": "salah"}).status_code == 401,
          "weak_rsa1024_rejected": weak_rejected}
assert cl.post("/api/login", json={"username": "alice", "password": "password123"}).status_code == 200
cl2.post("/api/login", json={"username": "carol", "password": "password123"})
import io
rows7 = []; first_id = None
for label in ("1KB", "100KB", "1MB", "10MB"):
    d = (DS / f"bin_{label}.bin").read_bytes(); c = hc.encrypt(d, PUB)
    t0 = T(); r = cl.post("/api/files", data={"file": (io.BytesIO(c), "x"), "name": f"bin_{label}.bin", "plain_size": len(d)},
                          content_type="multipart/form-data"); tu = T() - t0
    fid = r.get_json()["id"]; first_id = first_id or fid
    t0 = T(); dl = cl.get(f"/api/files/{fid}/download"); td = T() - t0
    ok = hashlib.sha256(hc.decrypt(dl.data, KEY)).hexdigest() == hashlib.sha256(d).hexdigest()
    rows7.append([label, len(d), len(c), round(tu * 1e3, 2), round(td * 1e3, 2), ok]); print("  ", rows7[-1])
write_csv("e7_server_roundtrip.csv", ["size", "plain_bytes", "stored_bytes", "upload_ms", "download_ms", "decrypt_hash_ok"], rows7)
checks["cross_user_download_404"] = cl2.get(f"/api/files/{first_id}/download").status_code == 404
checks["plaintext_upload_rejected_400"] = cl.post("/api/files", data={"file": (io.BytesIO(b"teks biasa tanpa enkripsi" * 20), "x"), "name": "a.txt"},
                                                   content_type="multipart/form-data").status_code == 400
tx = (DS / "txt_10KB.txt").read_bytes(); ctx = hc.encrypt(tx, PUB)
rid = cl.post("/api/files", data={"file": (io.BytesIO(ctx), "x"), "name": "t.txt", "plain_size": len(tx)},
              content_type="multipart/form-data").get_json()["id"]
stored_t = (pathlib.Path(tmp) / "blobs" / rid).read_bytes()
checks["plaintext_not_in_storage"] = all(tx[i:i + 16] not in stored_t for i in range(0, 2000, 16))
# tamper di penyimpanan -> server mendeteksi (hash) lalu klien mendeteksi (GCM)
p = pathlib.Path(tmp) / "blobs" / first_id; raw = bytearray(p.read_bytes()); raw[-1] ^= 1; p.write_bytes(bytes(raw))
checks["storage_tamper_detected_by_server_500"] = cl.get(f"/api/files/{first_id}/download").status_code == 500
write_csv("e7_server_checks.csv", ["check", "pass"], [[k, v] for k, v in checks.items()])
SUMMARY["e7_checks_all_pass"] = all(checks.values()); SUMMARY["e7_checks"] = checks

print("Pembuatan grafik akan dilakukan melalui script SVG terpisah.")
SUMMARY["files"] = {"e1": len(rows), "e5_trials": sum(r[1] for r in rows5)}
(RES / "summary.json").write_text(json.dumps(SUMMARY, indent=2, ensure_ascii=False))
print("SELESAI"); print(json.dumps(SUMMARY, indent=2, ensure_ascii=False))
