import csv
import html
import pathlib
import math

ROOT = pathlib.Path(__file__).parent.parent
RES = ROOT / "results"
FIG = RES / "figures"
FIG.mkdir(parents=True, exist_ok=True)

W, H = 1100, 650


def read_csv(name):
    with open(RES / name, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))



def save_chart(filename, title, subtitle, labels, series, ylabel, log_scale=False, y_max=None, x_label="Ukuran file"):
    p = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="550" y="38" text-anchor="middle" font-size="25" font-weight="bold">{html.escape(title)}</text>',
        f'<text x="550" y="67" text-anchor="middle" font-size="14" fill="#555">{html.escape(subtitle)}</text>'
    ]

    left, right, top, bottom = 115, 1040, 115, 510
    plot_h = bottom - top

    values = [float(v) for s in series for v in s["values"]]

    if log_scale:
        if any(v <= 0 for v in values):
            raise ValueError("Skala logaritmik membutuhkan semua nilai lebih dari 0")

        min_value = min(values)
        max_value = max(values)

        log_min = math.floor(math.log10(min_value))
        log_max = math.ceil(math.log10(max_value))

        if log_min == log_max:
            log_max += 1

        def scale(v):
            return (math.log10(v) - log_min) / (log_max - log_min)

        ticks = [10 ** i for i in range(log_min, log_max + 1)]

    else:
        max_value = y_max if y_max is not None else max(values + [1]) * 1.15

        def scale(v):
            return v / max_value

        ticks = [max_value * i / 5 for i in range(6)]

    for value in ticks:
        y = bottom - plot_h * scale(value)
        label_text = f"{value:g}" if log_scale else f"{value:.2f}"

        p.append(f'<line x1="{left}" y1="{y}" x2="{right}" y2="{y}" stroke="#ddd"/>')
        p.append(f'<text x="{left-12}" y="{y+5}" text-anchor="end" font-size="12">{label_text}</text>')

    p.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{bottom}" stroke="#555"/>')
    p.append(f'<line x1="{left}" y1="{bottom}" x2="{right}" y2="{bottom}" stroke="#555"/>')

    group_w = (right - left) / len(labels)
    bar_w = min(35, group_w / (len(series) * 1.5))

    for i, label in enumerate(labels):
        center = left + group_w * (i + 0.5)

        p.append(f'<text x="{center}" y="{bottom+25}" text-anchor="middle" font-size="12">{html.escape(str(label))}</text>')

        for j, s in enumerate(series):
            value = float(s["values"][i])
            height = plot_h * scale(value)
            x = center + (j - (len(series)-1)/2) * (bar_w+5) - bar_w/2
            y = bottom - height

            p.append(
                f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar_w:.2f}" '
                f'height="{height:.2f}" fill="{s["color"]}"/>'
            )

    p.append(f'<text x="575" y="555" text-anchor="middle" font-size="14">{html.escape(x_label)}</text>')
    p.append(f'<text x="25" y="315" font-size="13">{html.escape(ylabel)}</text>')

    legend_start = max(120, (W - len(series)*220)/2)

    for j, s in enumerate(series):
        x = legend_start + j*220
        p.append(f'<rect x="{x}" y="590" width="16" height="16" fill="{s["color"]}"/>')
        p.append(f'<text x="{x+23}" y="603" font-size="12">{html.escape(s["name"])}</text>')

    p.append("</svg>")
    (FIG / filename).write_text("\n".join(p), encoding="utf-8")
    print("Dibuat:", filename)


COLORS = ["#2878B5", "#E87524", "#32965A", "#9563B8"]


# E1 - Performa dataset
rows = read_csv("e1_dataset_performance.csv")
sizes_bytes = [1024, 10240, 102400, 1048576, 10485760]
labels = ["1 KB", "10 KB", "100 KB", "1 MB", "10 MB"]

enc, dec = [], []

for size in sizes_bytes:
    selected = [r for r in rows if int(r["size_bytes"]) == size]
    enc.append(sum(float(r["enc_ms_median"]) for r in selected)/len(selected))
    dec.append(sum(float(r["dec_ms_median"]) for r in selected)/len(selected))

save_chart(
    "fig1_time_vs_size.svg",
    "Performa Enkripsi dan Dekripsi",
    "Rata-rata waktu empat tipe file",
    labels,
    [
        {"name": "Enkripsi", "values": enc, "color": COLORS[0]},
        {"name": "Dekripsi", "values": dec, "color": COLORS[1]}
    ],
    "Waktu (ms)"
)


# E2 - Skalabilitas
rows = read_csv("e2_scalability.csv")

save_chart(
    "fig2_throughput.svg",
    "Throughput Enkripsi dan Dekripsi",
    "Pengujian skalabilitas ukuran file",
    [r["size_MB"] + " MB" for r in rows],
    [
        {"name": "Enkripsi", "values": [r["enc_MBps"] for r in rows], "color": COLORS[0]},
        {"name": "Dekripsi", "values": [r["dec_MBps"] for r in rows], "color": COLORS[1]}
    ],
    "Throughput (MiB/s)"
)



# E3 - Perbandingan baseline
rows = read_csv("e3_baseline_comparison.csv")

schemes = list(dict.fromkeys(r["scheme"] for r in rows))

# Pisahkan RSA-OAEP saja dari metode lainnya
rsa_scheme = next(
    (s for s in schemes if "RSA-OAEP saja" in s),
    None
)

aes_schemes = [s for s in schemes if s != rsa_scheme]

# Nama pendek untuk legenda grafik
scheme_names = {
    "Hybrid AES-256-GCM + RSA-OAEP (usulan)": "Hybrid AES-GCM",
    "AES-256-GCM saja (kunci pra-bagi)": "AES-GCM pra-bagi",
    "Hybrid AES-256-CBC+HMAC + RSA-OAEP": "Hybrid AES-CBC+HMAC"
}

# Grafik tiga metode utama
sizes = ["1KB", "10KB", "100KB", "1MB", "10MB"]

for metric, filename, title in [
    ("enc_ms", "fig3a_baseline_encryption.svg", "Perbandingan Waktu Enkripsi"),
    ("dec_ms", "fig3b_baseline_decryption.svg", "Perbandingan Waktu Dekripsi")
]:
    series = []

    for i, scheme in enumerate(aes_schemes):
        values = []

        for size in sizes:
            found = [
                r for r in rows
                if r["scheme"] == scheme and r["size"] == size
            ]

            if not found:
                raise ValueError(
                    f"Data tidak ditemukan: {scheme}, {size}"
                )

            values.append(float(found[0][metric]))

        series.append({
            "name": scheme_names.get(scheme, scheme),
            "values": values,
            "color": COLORS[i % len(COLORS)]
        })

    save_chart(
        filename,
        title,
        "Perbandingan tiga metode enkripsi simetris dan hybrid",
        sizes,
        series,
        "Waktu (ms)"
    )


# Grafik RSA-OAEP saja, hanya ukuran yang tersedia
if rsa_scheme:
    rsa_rows = [r for r in rows if r["scheme"] == rsa_scheme]

    rsa_sizes = ["1KB", "10KB", "100KB", "1MB"]
    enc_values = []
    dec_values = []

    for size in rsa_sizes:
        found = [r for r in rsa_rows if r["size"] == size]

        if not found:
            raise ValueError(f"Data RSA-OAEP tidak ditemukan: {size}")

        enc_values.append(float(found[0]["enc_ms"]))
        dec_values.append(float(found[0]["dec_ms"]))

    save_chart(
        "fig3c_rsa_only_encryption.svg",
        "Waktu Enkripsi RSA-OAEP Saja",
        "Pengujian langsung pada ukuran file yang tersedia",
        rsa_sizes,
        [
            {
                "name": "RSA-OAEP",
                "values": enc_values,
                "color": COLORS[0]
            }
        ],
        "Waktu (ms)"
    )

    save_chart(
        "fig3d_rsa_only_decryption.svg",
        "Waktu Dekripsi RSA-OAEP Saja",
        "Pengujian langsung pada ukuran file yang tersedia",
        rsa_sizes,
        [
            {
                "name": "RSA-OAEP",
                "values": dec_values,
                "color": COLORS[1]
            }
        ],
        "Waktu (ms)"
    )

print("Grafik E3 berhasil diperbarui.")


# E4 - Ukuran kunci RSA
rows = read_csv("e4_rsa_keysize.csv")

save_chart(
    "fig4_rsa_keysize.svg",
    "Pengaruh Ukuran Kunci RSA",
    "Perbandingan waktu operasi RSA",
    [str(r["rsa_bits"]) + " bit" for r in rows],
    [
        {
            "name": "Key generation",
            "values": [float(r["keygen_s_median"]) * 1000 for r in rows],
            "color": COLORS[0]
        },
        {
            "name": "Wrap",
            "values": [r["wrap_ms"] for r in rows],
            "color": COLORS[1]
        },
        {
            "name": "Unwrap",
            "values": [r["unwrap_ms"] for r in rows],
            "color": COLORS[2]
        }
    ],
    "Waktu (ms, skala logaritmik)",
    log_scale=True,
    x_label="Ukuran kunci RSA (bit)"
)


# E5 - Deteksi manipulasi
rows = read_csv("e5_tamper_detection.csv")

short_labels = [
    "Magic",
    "Panjang kunci",
    "Wrapped key",
    "IV",
    "Ciphertext",
    "Tag GCM",
    "Kunci privat",
    "Truncation",
    "Tukar header"
]

save_chart(
    "fig5_tamper_detection.svg",
    "Keberhasilan Deteksi Manipulasi",
    "Persentase percobaan manipulasi yang terdeteksi",
    short_labels,
    [
        {
            "name": "Terdeteksi (%)",
            "values": [float(r["persen"]) for r in rows],
            "color": COLORS[2]
        }
    ],
    "Persentase (%)",
    y_max=100,
    x_label="Skenario pengujian"
)


# E6 - Entropi
rows = read_csv("e6_entropy.csv")

save_chart(
    "fig6_entropy.svg",
    "Entropi Plaintext dan Ciphertext",
    "Pengukuran entropi Shannon per byte",
    [r["type_1MB"].upper() for r in rows],
    [
        {"name": "Plaintext", "values": [r["entropy_plain_bpb"] for r in rows], "color": COLORS[0]},
        {"name": "Ciphertext", "values": [r["entropy_cipher_bpb"] for r in rows], "color": COLORS[1]}
    ],
    "Entropi (bit/byte)",
    y_max=8,
    x_label="Jenis file"
)


# E7 - Integrasi server
rows = read_csv("e7_server_roundtrip.csv")

save_chart(
    "fig7_server_roundtrip.svg",
    "Performa Integrasi Server",
    "Waktu upload dan download file terenkripsi",
    [r["size"] for r in rows],
    [
        {"name": "Upload", "values": [r["upload_ms"] for r in rows], "color": COLORS[0]},
        {"name": "Download", "values": [r["download_ms"] for r in rows], "color": COLORS[1]}
    ],
    "Waktu (ms)",
    x_label="Ukuran file"
)

print("\nSemua grafik SVG selesai dibuat.")
