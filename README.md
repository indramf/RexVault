# RexVault

**Secure Your Digital World.**

RexVault adalah aplikasi penyimpanan file berbasis web yang menerapkan teknologi *hybrid cryptography* untuk menjaga kerahasiaan dan integritas file pengguna. Sistem ini mengombinasikan algoritma **AES-256-GCM** dan **RSA-OAEP** untuk mengenkripsi file sebelum dikirim dan disimpan di server.

## Tentang RexVault

RexVault dikembangkan sebagai implementasi sistem penyimpanan file yang mengutamakan keamanan melalui mekanisme *client-side encryption*.

File dienkripsi menggunakan AES-256-GCM, sedangkan kunci AES dilindungi menggunakan RSA-OAEP. Dengan pendekatan ini, server menerima dan menyimpan file dalam bentuk ciphertext.

## Fitur Utama

- **Hybrid Encryption:** Mengombinasikan AES-256-GCM dan RSA-OAEP.
- **Client-Side Encryption:** Enkripsi dan dekripsi file dilakukan di sisi klien.
- **Secure File Storage:** Server menyimpan file dalam bentuk terenkripsi.
- **Data Integrity:** AES-GCM menyediakan autentikasi untuk mendeteksi perubahan data.
- **RSA Key Management:** Menggunakan pasangan kunci publik dan privat RSA.
- **User Authentication:** Mendukung autentikasi pengguna.
- **File Decryption:** File dapat dipulihkan menggunakan kunci privat yang sesuai.

## Teknologi

| Teknologi | Kegunaan |
|---|---|
| Python 3.12 | Bahasa pemrograman backend |
| Flask | Framework aplikasi web |
| JavaScript | Implementasi kriptografi sisi klien |
| HTML | Struktur antarmuka |
| Cryptography | Operasi kriptografi |
| AES-256-GCM | Enkripsi dan autentikasi file |
| RSA-OAEP | Perlindungan kunci AES |
| SQLite | Penyimpanan metadata |

## Arsitektur Hybrid Cryptography

RexVault menggunakan mekanisme hybrid cryptography dengan alur berikut:

1. Pengguna memilih file yang akan disimpan.
2. Sistem menghasilkan kunci AES-256 secara acak.
3. File dienkripsi menggunakan AES-256-GCM.
4. Kunci AES dienkripsi menggunakan kunci publik RSA dengan skema RSA-OAEP.
5. Ciphertext dan metadata enkripsi dikirim ke server.
6. Server menyimpan file terenkripsi.
7. Saat file diunduh, pengguna menggunakan kunci privat RSA untuk memperoleh kembali kunci AES.
8. File didekripsi menggunakan AES-256-GCM dan integritasnya diverifikasi.

## Struktur Proyek

```text
RexVault/
├── app/
│   ├── server.py
│   ├── hybrid_crypto.py
│   ├── static/
│   │   ├── index.html
│   │   └── hybrid.js
│   └── data/
├── dataset/
│   └── manifest.csv
├── experiments/
│   ├── make_dataset.py
│   ├── run_experiments.py
│   └── generate_figures.py
├── results/
│   ├── figures/
│   ├── e1_dataset_performance.csv
│   ├── e2_scalability.csv
│   ├── e3_baseline_comparison.csv
│   ├── e4_rsa_keysize.csv
│   ├── e5_tamper_detection.csv
│   ├── e6_entropy.csv
│   ├── e7_server_checks.csv
│   ├── e7_server_roundtrip.csv
│   └── summary.json
├── tests/
│   ├── node_helper.js
│   └── test_crypto.py
├── requirements.txt
├── requirements-experiments.txt
├── .gitignore
└── README.md
```

## Persyaratan Sistem

- Python 3.12 atau versi yang kompatibel.
- Node.js untuk kebutuhan pengujian tertentu.
- Browser modern.
- Git.

## Instalasi

### 1. Clone repositori

```bash
git clone https://github.com/USERNAME/RexVault.git
cd RexVault
```

Ganti `USERNAME` dengan username GitHub pemilik repositori.

### 2. Buat virtual environment

```bash
python -m venv .venv
```

Aktifkan pada Windows Git Bash:

```bash
source .venv/Scripts/activate
```

### 3. Instal dependensi aplikasi

```bash
python -m pip install -r requirements.txt
```

### 4. Jalankan aplikasi

```bash
python app/server.py
```

Buka alamat lokal yang ditampilkan di terminal untuk mengakses RexVault.

## Menjalankan Eksperimen

Instal dependensi tambahan:

```bash
python -m pip install -r requirements-experiments.txt
```

Membuat dataset pengujian:

```bash
python experiments/make_dataset.py
```

Menjalankan seluruh eksperimen:

```bash
python experiments/run_experiments.py
```

Membuat visualisasi hasil:

```bash
python experiments/generate_figures.py
```

Hasil eksperimen disimpan dalam direktori `results/`, sedangkan grafik disimpan dalam `results/figures/`.

## Keamanan

- Kunci privat RSA merupakan informasi sensitif dan harus dijaga oleh pengguna.
- Jangan mengunggah private key, file konfigurasi rahasia, atau database lokal ke repositori publik.
- Server menyimpan file dalam bentuk terenkripsi.
- Keamanan sistem tetap bergantung pada implementasi aplikasi dan pengelolaan kunci.
- Hasil eksperimen tidak dengan sendirinya membuktikan bahwa sistem kebal terhadap seluruh jenis serangan.

## Tujuan Pengembangan

RexVault dikembangkan sebagai implementasi dan bahan evaluasi penerapan hybrid cryptography pada sistem penyimpanan file berbasis web, khususnya menggunakan kombinasi AES-256-GCM dan RSA-OAEP.

---

**RexVault — Secure Your Digital World.**