# RexVault

**Amankan File Digital Anda.**

RexVault adalah aplikasi penyimpanan file berbasis web yang menerapkan teknologi *Hybrid Cryptography* untuk menjaga kerahasiaan dan integritas file pengguna. Sistem ini mengombinasikan algoritma **AES-256-GCM** dan **RSA-OAEP** untuk mengenkripsi file sebelum dikirim dan disimpan di server.

## Tentang RexVault

RexVault dikembangkan sebagai implementasi sistem penyimpanan file yang mengutamakan keamanan melalui mekanisme *Client-Side Encryption*.

Proses enkripsi dan dekripsi dilakukan di sisi klien menggunakan JavaScript. File dienkripsi menggunakan AES-256-GCM, sedangkan kunci AES dilindungi menggunakan RSA-OAEP dengan pasangan kunci publik dan privat RSA.

Dengan pendekatan ini, server hanya menerima dan menyimpan file dalam bentuk ciphertext. Pengguna tetap memiliki kendali atas kunci privat yang digunakan untuk memulihkan file.

## Fitur Utama

- **Hybrid Encryption:** Mengombinasikan AES-256-GCM dan RSA-OAEP untuk perlindungan file.
- **Client-Side Encryption:** Proses enkripsi dan dekripsi dilakukan di sisi klien sebelum file dikirim atau setelah diunduh.
- **Secure File Storage:** Server menyimpan file dalam bentuk ciphertext.
- **Data Integrity:** AES-GCM menyediakan autentikasi data untuk mendeteksi perubahan atau manipulasi ciphertext.
- **RSA Key Management:** Menggunakan pasangan kunci publik dan privat RSA.
- **User Authentication:** Mendukung registrasi, login, dan logout pengguna.
- **File Management:** Mendukung unggah, unduh, dan penghapusan file.
- **Drag and Drop Upload:** Mendukung pemilihan file melalui tombol maupun mekanisme seret dan lepaskan.
- **Private Key Upload:** Mendukung pemilihan dan pemuatan kunci privat berformat PEM.
- **File Decryption:** File dapat dipulihkan menggunakan kunci privat RSA yang sesuai.

## Teknologi yang Digunakan

| Teknologi | Kegunaan |
|---|---|
| Python 3.12 | Bahasa pemrograman backend |
| Flask | Framework aplikasi web |
| JavaScript | Implementasi kriptografi sisi klien |
| HTML5 | Struktur antarmuka aplikasi |
| CSS3 | Desain dan tampilan antarmuka |
| Python Cryptography | Operasi kriptografi pada backend |
| AES-256-GCM | Enkripsi dan autentikasi file |
| RSA-OAEP | Perlindungan kunci AES |
| SQLite | Penyimpanan metadata pengguna dan file |
| Node.js | Kebutuhan pengujian kriptografi tertentu |

## Arsitektur Hybrid Cryptography

RexVault menggunakan mekanisme *Hybrid Cryptography* yang menggabungkan algoritma simetris AES-256-GCM dan algoritma asimetris RSA-OAEP.

### Alur Enkripsi

1. Pengguna memilih file yang akan disimpan.
2. Sistem menghasilkan kunci AES-256 secara acak.
3. File dienkripsi menggunakan AES-256-GCM.
4. Kunci AES dienkripsi menggunakan kunci publik RSA dengan skema RSA-OAEP.
5. Ciphertext, kunci AES yang telah dibungkus (wrapped key), IV, dan metadata enkripsi dikemas menjadi satu kontainer.
6. Kontainer terenkripsi dikirim ke server untuk disimpan.

### Alur Dekripsi

1. Pengguna memilih file terenkripsi yang akan diunduh.
2. Server mengirimkan kontainer terenkripsi kepada pengguna.
3. Pengguna memasukkan atau memuat kunci privat RSA yang sesuai.
4. Kunci AES dipulihkan menggunakan RSA-OAEP.
5. File didekripsi menggunakan AES-256-GCM.
6. Sistem memverifikasi autentikasi dan integritas data sebelum menghasilkan file asli.

## Struktur Proyek

```text
RexVault/
├── app/
│   ├── server.py
│   ├── hybrid_crypto.py
│   ├── static/
│   │   ├── index.html
│   │   ├── style.css
│   │   ├── app.js
│   │   ├── hybrid.js
│   │   └── rexvault-logo.png
│   └── data/
│
├── dataset/
│   └── manifest.csv
│
├── dataset_real/
│   ├── archives/
│   ├── binary/
│   ├── csv/
│   ├── docx/
│   ├── images/
│   ├── pdf/
│   ├── presentations/
│   ├── spreadsheets/
│   ├── txt/
│   └── manifest.csv
│
├── experiments/
│   ├── make_dataset.py
│   ├── create_real_manifest.py
│   ├── validate_real_dataset.py
│   ├── run_experiments.py
│   ├── run_real_dataset.py
│   ├── generate_figures.py
│   └── generate_e8_figures.py
│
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
│   ├── e8_real_dataset_performance.csv
│   ├── e8_real_dataset_summary.json
│   └── summary.json
│
├── tests/
│   ├── node_helper.js
│   └── test_crypto.py
│
├── requirements.txt
├── requirements-experiments.txt
├── .gitignore
└── README.md
```

## Persyaratan Sistem

Sebelum menjalankan RexVault, pastikan perangkat telah memiliki:

- Python 3.12 atau versi yang kompatibel.
- Node.js untuk kebutuhan pengujian tertentu.
- Browser modern yang mendukung Web Crypto API.
- Git untuk mengkloning repositori.

## Instalasi dan Menjalankan Aplikasi

### 1. Clone repositori

```bash
git clone https://github.com/indramf/RexVault.git
cd RexVault
```

### 2. Membuat virtual environment

```bash
python -m venv .venv
```

Aktifkan virtual environment pada Windows Git Bash:

```bash
source .venv/Scripts/activate
```

Untuk Windows Command Prompt:

```bash
.venv\Scripts\activate
```

### 3. Instal dependensi

Instal dependensi utama aplikasi:

```bash
python -m pip install -r requirements.txt
```

### 4. Menjalankan aplikasi

```bash
python app/server.py
```

Setelah server berjalan, buka alamat lokal yang ditampilkan pada terminal melalui browser.

## Menjalankan Eksperimen

RexVault dilengkapi dengan serangkaian eksperimen untuk mengevaluasi performa, keamanan, integritas, dan karakteristik algoritma kriptografi yang digunakan.

Eksperimen dibagi menjadi E1–E7 menggunakan dataset sintetis dan pengujian sistem, serta E8 menggunakan kumpulan file uji dari repositori publik.

### 1. Instal dependensi eksperimen

```bash
python -m pip install -r requirements-experiments.txt
```

### 2. Eksperimen E1–E7

Buat dataset sintetis:

```bash
python experiments/make_dataset.py
```

Jalankan seluruh eksperimen:

```bash
python experiments/run_experiments.py
```

Hasil pengujian akan disimpan dalam direktori `results/`.

### 3. Eksperimen E8 – Public Sample-File Dataset

E8 menggunakan kumpulan file uji dari repositori publik [domdomegg/sample-files](https://github.com/domdomegg/sample-files) yang menggunakan lisensi CC0 1.0 Universal.

Dataset mencakup berbagai format file, seperti TXT, CSV, BIN, ZIP, DOCX, JPG, PNG, PDF, PPTX, dan XLSX.

Validasi dataset:

```bash
python experiments/validate_real_dataset.py
```

Jalankan pengujian performa:

```bash
python experiments/run_real_dataset.py
```

Hasil pengujian disimpan dalam:

- `results/e8_real_dataset_performance.csv`
- `results/e8_real_dataset_summary.json`

### 4. Membuat Visualisasi

Membuat grafik eksperimen E1–E7:

```bash
python experiments/generate_figures.py
```

Membuat grafik eksperimen E8:

```bash
python experiments/generate_e8_figures.py
```

Seluruh grafik disimpan dalam direktori:

```text
results/figures/
```

## Pengujian Sistem

Pengujian dilakukan untuk memastikan fungsi kriptografi dan mekanisme keamanan aplikasi berjalan sesuai dengan rancangan.

Beberapa aspek yang dievaluasi meliputi:

- Keberhasilan enkripsi dan dekripsi file.
- Verifikasi integritas file menggunakan AES-GCM.
- Deteksi manipulasi ciphertext.
- Pengaruh ukuran file terhadap waktu enkripsi dan dekripsi.
- Pengaruh ukuran kunci RSA terhadap performa.
- Perbandingan beberapa skema kriptografi.
- Pengujian autentikasi dan otorisasi pengguna.
- Evaluasi performa menggunakan dataset sintetis dan kumpulan file uji publik.

Hasil pengujian dapat dilihat pada file CSV, JSON, dan grafik yang tersedia di direktori `results/`.

## Keamanan

Beberapa hal yang perlu diperhatikan dalam penggunaan RexVault:

- Kunci privat RSA merupakan informasi sensitif dan harus dijaga oleh pengguna.
- Jangan mengunggah file kunci privat (`.pem`), file konfigurasi rahasia (`.env`), atau database lokal ke repositori publik.
- Server menyimpan file dalam bentuk terenkripsi.
- Proses dekripsi membutuhkan kunci privat yang sesuai.
- AES-256-GCM menyediakan autentikasi ciphertext untuk mendeteksi perubahan data.
- Keamanan sistem tetap bergantung pada implementasi aplikasi, pengelolaan kunci, autentikasi, dan konfigurasi lingkungan.
- Hasil eksperimen merupakan evaluasi berdasarkan skenario pengujian yang dilakukan dan tidak membuktikan bahwa sistem kebal terhadap seluruh jenis serangan.

## Tujuan Pengembangan

RexVault dikembangkan sebagai implementasi sekaligus bahan evaluasi penerapan *Hybrid Cryptography* pada sistem penyimpanan file berbasis web.

Melalui kombinasi AES-256-GCM dan RSA-OAEP, proyek ini bertujuan menunjukkan bagaimana enkripsi simetris dan asimetris dapat bekerja bersama untuk memberikan perlindungan kerahasiaan serta integritas file digital.

---

**RexVault — Amankan File Digital Anda.**