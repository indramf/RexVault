from __future__ import annotations

import csv
import html
import math
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "results" / "e8_real_dataset_performance.csv"
OUTPUT_DIR = ROOT / "results" / "figures"

NAVY = "#203B65"
BLUE = "#38BDF8"
GRAY = "#64748B"
LIGHT = "#E2E8F0"


def read_data():
    with CSV_PATH.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def fmt(value):
    if value >= 100:
        return f"{value:,.1f}"
    if value >= 1:
        return f"{value:.2f}"
    return f"{value:.4f}"


def make_chart(data, title, axis_label, series, ticks, filename):
    width = 1200
    left = 300
    right = 1060
    top = 115
    row_height = 52
    bottom = 85
    height = top + len(data) * row_height + bottom

    min_value = min(ticks)
    max_value = max(ticks)

    def x_position(value):
        value = max(min_value, min(max_value, value))
        ratio = (
            math.log10(value) - math.log10(min_value)
        ) / (
            math.log10(max_value) - math.log10(min_value)
        )
        return left + ratio * (right - left)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="{width/2}" y="42" text-anchor="middle" '
        f'font-family="Arial" font-size="25" font-weight="bold" '
        f'fill="{NAVY}">{html.escape(title)}</text>',
    ]

    # Legend
    legend_x = left
    for item in series:
        parts.append(
            f'<rect x="{legend_x}" y="70" width="15" height="15" '
            f'fill="{item["color"]}"/>'
        )
        parts.append(
            f'<text x="{legend_x + 23}" y="83" '
            f'font-family="Arial" font-size="14" fill="{GRAY}">'
            f'{html.escape(item["label"])}</text>'
        )
        legend_x += 210

    # Grid and logarithmic axis
    for tick in ticks:
        x = x_position(tick)
        parts.append(
            f'<line x1="{x:.2f}" y1="{top-12}" '
            f'x2="{x:.2f}" y2="{height-bottom}" '
            f'stroke="{LIGHT}" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x:.2f}" y="{height-bottom+23}" '
            f'text-anchor="middle" font-family="Arial" '
            f'font-size="13" fill="{GRAY}">{fmt(tick)}</text>'
        )

    # Bars
    for i, item in enumerate(data):
        center_y = top + i * row_height + row_height / 2

        parts.append(
            f'<text x="{left-18}" y="{center_y+5}" '
            f'text-anchor="end" font-family="Arial" '
            f'font-size="14" fill="{NAVY}">'
            f'{html.escape(item["filename"])}</text>'
        )

        bar_height = 13
        gap = 4
        total_height = len(series) * bar_height + (
            len(series) - 1
        ) * gap
        first_y = center_y - total_height / 2

        for j, item_series in enumerate(series):
            value = float(item[item_series["key"]])
            x = x_position(value)
            y = first_y + j * (bar_height + gap)
            bar_width = max(1, x - left)

            parts.append(
                f'<rect x="{left}" y="{y:.2f}" '
                f'width="{bar_width:.2f}" height="{bar_height}" '
                f'rx="3" fill="{item_series["color"]}"/>'
            )

            parts.append(
                f'<text x="{x+7:.2f}" y="{y+11:.2f}" '
                f'font-family="Arial" font-size="11" fill="{NAVY}">'
                f'{fmt(value)}</text>'
            )

    parts.extend([
        f'<text x="{(left+right)/2}" y="{height-22}" '
        f'text-anchor="middle" font-family="Arial" '
        f'font-size="15" fill="{NAVY}">'
        f'{html.escape(axis_label)} (skala logaritmik)</text>',
        '</svg>',
    ])

    output_path = OUTPUT_DIR / filename
    output_path.write_text("\n".join(parts), encoding="utf-8")
    print(f"Grafik dibuat: {output_path}")


def main():
    if not CSV_PATH.exists():
        raise FileNotFoundError(
            f"File hasil E8 tidak ditemukan: {CSV_PATH}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    data = read_data()

    if not data:
        raise ValueError("CSV E8 tidak memiliki data.")

    # Grafik 1: waktu enkripsi dan dekripsi
    make_chart(
        data,
        "Waktu Enkripsi dan Dekripsi Dataset E8",
        "Waktu (ms)",
        [
            {
                "label": "Enkripsi",
                "key": "encryption_median_ms",
                "color": NAVY,
            },
            {
                "label": "Dekripsi",
                "key": "decryption_median_ms",
                "color": BLUE,
            },
        ],
        [0.01, 0.1, 1, 10, 100],
        "e8_encryption_decryption_time.svg",
    )

    # Grafik 2: throughput enkripsi dan dekripsi
    make_chart(
        data,
        "Throughput Enkripsi dan Dekripsi Dataset E8",
        "Throughput (MiB/s)",
        [
            {
                "label": "Enkripsi",
                "key": "encryption_throughput_mib_s",
                "color": NAVY,
            },
            {
                "label": "Dekripsi",
                "key": "decryption_throughput_mib_s",
                "color": BLUE,
            },
        ],
        [0.1, 1, 10, 100, 1000],
        "e8_encryption_decryption_throughput.svg",
    )

    # Grafik 3: persentase overhead terhadap ukuran asli
    for item in data:
        size = int(item["size_bytes"])
        overhead = int(item["overhead_bytes"])
        item["overhead_percent"] = (
            overhead / size * 100 if size else 0
        )

    make_chart(
        data,
        "Persentase Overhead Penyimpanan Dataset E8",
        "Overhead (%)",
        [
            {
                "label": "Overhead",
                "key": "overhead_percent",
                "color": BLUE,
            },
        ],
        [0.0001, 0.001, 0.01, 0.1, 1, 10, 100, 1000],
        "e8_storage_overhead.svg",
    )


if __name__ == "__main__":
    main()
