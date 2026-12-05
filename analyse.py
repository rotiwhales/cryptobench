"""Compute the tables (median, IQR) and plots for one CryptoBench run.

Usage:  python analyse.py results/run-1 "Usual machine"
        python analyse.py results/run-2 "Second environment"

Reads <dir>/raw.csv and writes into the same directory:
    kem_table.csv, signature_table.csv, aead_table.csv   (times in ms)
    tables.md                                            (all three tables, rounded)
    kem_plot.png, signature_plot.png, aead_plot.png
"""

import csv
import os
import statistics
import sys
from collections import defaultdict
from decimal import Decimal

import matplotlib

matplotlib.use("Agg")  # write files only, no window
import matplotlib.pyplot as plt

# Algorithm order follows Tables 1-3 of the brief.
KEM_ALGS = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384",
            "ECDH-P-521", "X25519", "ML-KEM-768", "ML-KEM-1024"]
SIG_ALGS = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384",
            "ECDSA-P-521", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
AEAD_ALGS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
KEM_OPS = ["keygen", "encapsulate", "decapsulate"]
SIG_OPS = ["keygen", "sign", "verify"]
AEAD_OPS = ["encrypt", "decrypt"]
MSG_SIZES = [64, 1024, 16384, 1048576]


def load(path):
    """Group the timings (in ms) by (part, algorithm, operation, message_bytes),
    leaving out run 0, the warm-up."""
    times = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if int(row["run"]) == 0:
                continue
            key = (row["part"], row["algorithm"], row["operation"], int(row["message_bytes"]))
            times[key].append(int(row["nanoseconds"]) / 1e6)
    return times


def summarise(values):
    """Median and IQR, with quartiles from statistics.quantiles(n=4) as the brief says."""
    q1, _, q3 = statistics.quantiles(values, n=4)
    return statistics.median(values), q3 - q1


def sig(x, figures=3):
    """Format x to 3 significant figures without scientific notation, keeping
    trailing zeros (e.g. 2200, 31.0, 0.0200, 0.00842)."""
    d = Decimal(f"{x:.{figures}g}")
    decimals = max(0, figures - 1 - d.adjusted())
    return f"{d:.{decimals}f}"


def make_table(times, part, algs, ops, sizes=(0,)):
    """One row per algorithm (and message size): [alg, size, med, iqr, med, iqr, ...]."""
    rows = []
    for alg in algs:
        for size in sizes:
            row = [alg, size]
            for op in ops:
                values = times[(part, alg, op, size)]
                expected = 20 if (op == "keygen" and alg.startswith("RSA")) else 100
                if len(values) != expected:
                    sys.exit(f"{part} {alg} {op} {size}: {len(values)} runs, expected {expected}")
                row += summarise(values)
            rows.append(row)
    return rows


def write_csv(path, rows, ops, with_size):
    header = ["algorithm"] + (["message_bytes"] if with_size else [])
    for op in ops:
        header += [f"{op}_median_ms", f"{op}_iqr_ms"]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for alg, size, *nums in rows:
            w.writerow([alg] + ([size] if with_size else []) + [f"{n:.6g}" for n in nums])


def markdown(title, rows, ops, with_size):
    head = "| Algorithm |" + (" Message (B) |" if with_size else "")
    rule = "|---|" + ("---:|" if with_size else "")
    for op in ops:
        head += f" {op} median | {op} IQR |"
        rule += "---:|---:|"
    lines = [f"### {title}", "", head, rule]
    for alg, size, *nums in rows:
        line = f"| {alg} |" + (f" {size:,} |" if with_size else "")
        lines.append(line + "".join(f" {sig(n)} |" for n in nums))
    return "\n".join(lines) + "\n"


def bar_plot(path, rows, ops, title):
    """Grouped bars: algorithms on the x-axis, one bar per operation, log time axis."""
    fig, ax = plt.subplots(figsize=(11, 5))
    width = 0.8 / len(ops)
    for i, op in enumerate(ops):
        xs = [j + (i - (len(ops) - 1) / 2) * width for j in range(len(rows))]
        medians = [row[2 + 2 * i] for row in rows]
        ax.bar(xs, medians, width, label=op)
    ax.set_xticks(range(len(rows)))
    ax.set_xticklabels([row[0] for row in rows], rotation=30, ha="right")
    ax.set_yscale("log")
    ax.set_ylabel("Median time (ms)")
    ax.set_xlabel("Algorithm")
    ax.set_title(title)
    ax.grid(axis="y", which="major", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def line_plot(path, rows, title):
    """Median encrypt time against message length, one line per algorithm, log-log."""
    fig, ax = plt.subplots(figsize=(8, 5))
    for alg in AEAD_ALGS:
        points = [(size, med) for a, size, med, *_ in rows if a == alg]
        ax.plot([p[0] for p in points], [p[1] for p in points], marker="o", label=alg)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(MSG_SIZES)
    ax.set_xticklabels(["64", "1024", "16,384", "1,048,576"])
    ax.set_xlabel("Message length (bytes)")
    ax.set_ylabel("Median encrypt time (ms)")
    ax.set_title(title)
    ax.grid(which="major", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def main():
    if len(sys.argv) != 3:
        sys.exit('usage: python analyse.py <run-directory> "<environment label>"')
    out_dir, label = sys.argv[1], sys.argv[2]
    times = load(os.path.join(out_dir, "raw.csv"))

    kem = make_table(times, "kem", KEM_ALGS, KEM_OPS)
    sig_rows = make_table(times, "signature", SIG_ALGS, SIG_OPS)
    aead = make_table(times, "aead", AEAD_ALGS, AEAD_OPS, MSG_SIZES)

    write_csv(os.path.join(out_dir, "kem_table.csv"), kem, KEM_OPS, False)
    write_csv(os.path.join(out_dir, "signature_table.csv"), sig_rows, SIG_OPS, False)
    write_csv(os.path.join(out_dir, "aead_table.csv"), aead, AEAD_OPS, True)

    with open(os.path.join(out_dir, "tables.md"), "w") as f:
        f.write(f"# {label}: median and IQR, times in milliseconds\n\n")
        f.write(markdown(f"Key establishment ({label})", kem, KEM_OPS, False) + "\n")
        f.write(markdown(f"Digital signatures ({label})", sig_rows, SIG_OPS, False) + "\n")
        f.write(markdown(f"Authenticated encryption ({label})", aead, AEAD_OPS, True))

    bar_plot(os.path.join(out_dir, "kem_plot.png"), kem, KEM_OPS,
             f"Key establishment: median time per operation\n{label}")
    bar_plot(os.path.join(out_dir, "signature_plot.png"), sig_rows, SIG_OPS,
             f"Digital signatures: median time per operation\n{label}")
    line_plot(os.path.join(out_dir, "aead_plot.png"), aead,
              f"Authenticated encryption: median encrypt time\n{label}")
    print(f"Wrote tables and plots to {out_dir}")


if __name__ == "__main__":
    main()
