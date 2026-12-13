"""Write the Q1 study's JSON summary, figure and Markdown table."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from vfqec.pqc.mlkem import Q

# Decryption failure rates published in FIPS 203, Table 1.
PUBLISHED_LOG2 = {"ML-KEM-512": -138.8, "ML-KEM-768": -164.8, "ML-KEM-1024": -174.8}


def table(result: dict) -> str:
    lines = [
        "| Parameter set | Noise std (model / measured) | Max abs noise seen | "
        "Bit errors / coefficients | Message failure (model) |",
        "|---|---|---|---|---|",
    ]
    for row in result["rows"]:
        a, e = row["analytic"], row["empirical"]
        name = row["parameters"]["name"]
        if row["real"]:
            fail = f"2^{a['message_failure_log2']:.1f} (FIPS 203: 2^{PUBLISHED_LOG2[name]})"
        else:
            lo, hi = e["message_error_rate_95ci"]
            fail = (
                f"{a['message_failure_independent']:.3g} vs measured "
                f"{e['message_errors'] / e['encryptions']:.3g} [{lo:.3g}, {hi:.3g}]"
            )
        lines.append(
            f"| {name} | {a['noise_std']:.1f} / {e['noise_std']:.1f} | "
            f"{e['max_abs_noise']} (threshold {result['threshold']}) | "
            f"{e['bit_errors']} / {e['coefficients']} | {fail} |"
        )
    return "\n".join(lines)


def figure(result: dict, path: Path) -> None:
    fig, (left, right) = plt.subplots(1, 2, figsize=(12, 4.5))
    edges = np.arange(-Q // 2, Q // 2 + 2, 16)
    centres = (edges[:-1] + edges[1:]) / 2
    for row in result["rows"]:
        hist = np.array(row["empirical"]["histogram"], dtype=float)
        if hist.sum() == 0:
            continue
        style = "-" if row["real"] else ":"
        left.plot(centres, hist / hist.sum(), style, label=row["parameters"]["name"])
    for x in (-result["threshold"], result["threshold"]):
        left.axvline(x, color="black", lw=1)
    left.set_yscale("log")
    left.set_xlabel("decryption noise per coefficient")
    left.set_ylabel("fraction of coefficients")
    left.set_title("Noise vs the q/4 decision threshold")
    left.legend(fontsize=7)

    toys = [r for r in result["rows"] if not r["real"]]
    if toys:
        etas = [r["parameters"]["eta1"] for r in toys]
        model = [r["analytic"]["coefficient_failure_probability"] for r in toys]
        rate = [r["empirical"]["coefficient_error_rate"] for r in toys]
        ci = np.array([r["empirical"]["coefficient_error_rate_95ci"] for r in toys])
        right.plot(etas, model, "o-", label="model (independent-terms convolution)")
        right.errorbar(
            etas,
            rate,
            yerr=[np.array(rate) - ci[:, 0], ci[:, 1] - np.array(rate)],
            fmt="s",
            capsize=3,
            label="measured, 95% Wilson interval",
        )
        right.set_yscale("log")
        right.set_xlabel("eta (toy k=3 sets, insecure)")
        right.set_ylabel("bit error rate per coefficient")
        right.set_title("Toy variations: model vs measurement")
        right.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def write_study(result: dict, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(result, indent=2, allow_nan=False))
    (out / "table.md").write_text(table(result) + "\n")
    figure(result, out / "noise.png")
    return out
