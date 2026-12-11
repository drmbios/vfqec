"""Pre-specified S1 analysis: case-bootstrap contrasts, descriptive extensions, figure."""

import json
from pathlib import Path

import numpy as np

from vfqec.streaming_study import protocol_digest

BLUE, GRAY, INK, MUTED = "#257de0", "#9c9c9c", "#191919", "#666666"


def _validate(results: list[dict], protocol: dict) -> dict[str, dict]:
    digest = protocol_digest(protocol)
    by_id = {}
    for result in results:
        case = result["case"]
        if result["protocol_sha256"] != digest:
            raise ValueError(f"{case['id']} was produced under another protocol")
        if case not in protocol["cases"]:
            raise ValueError(f"{case['id']} is not a frozen protocol case")
        if case["id"] in by_id:
            raise ValueError(f"Duplicate case {case['id']}")
        for name, values in result["methods"].items():
            errors = np.asarray(values["errors"])
            if errors.ndim != 1 or np.any(errors < 0) or np.any(errors > values["shots"]):
                raise ValueError(f"Invalid failure series for {case['id']} {name}")
        by_id[case["id"]] = result
    missing = [c["id"] for c in protocol["cases"] if c["id"] not in by_id]
    if missing:
        raise ValueError(f"Incomplete campaign; missing {missing}")
    return by_id


def _final(result: dict, method: str) -> float:
    values = result["methods"][method]
    return values["errors"][-1] / values["shots"]


def _bootstrap(values: np.ndarray, protocol: dict, levels: dict) -> dict:
    rng = np.random.default_rng(protocol["bootstrap_seed"])
    index = rng.integers(0, len(values), (protocol["bootstrap_replicates"], len(values)))
    means = values[index].mean(axis=1)
    return {
        name: np.quantile(means, [(1 - level) / 2, (1 + level) / 2]).tolist()
        for name, level in levels.items()
    }


def _contrast(spec: dict, rows: list[dict], protocol: dict, primary: bool) -> dict:
    differences = np.array(
        [_final(r, spec["candidate"]) - _final(r, spec["reference"]) for r in rows]
    )
    family = len(protocol["primary"])
    bonferroni = 1 - protocol["familywise_alpha"] / family
    intervals = _bootstrap(differences, protocol, {"ci95": 0.95, "bonferroni": bonferroni})
    summary = {
        **spec,
        "role": "primary" if primary else "secondary",
        "cases": len(rows),
        "difference_direction": "candidate minus reference; negative favours candidate",
        "mean_candidate": float(np.mean([_final(r, spec["candidate"]) for r in rows])),
        "mean_reference": float(np.mean([_final(r, spec["reference"]) for r in rows])),
        "mean_difference": float(differences.mean()),
        "ci95": intervals["ci95"],
        "wins_ties_losses": [
            int(np.sum(differences < 0)),
            int(np.sum(differences == 0)),
            int(np.sum(differences > 0)),
        ],
        "paired_differences": {
            r["case"]["id"]: float(d) for r, d in zip(rows, differences, strict=True)
        },
    }
    reference_mean = summary["mean_reference"]
    summary["relative_change"] = (
        summary["mean_difference"] / reference_mean if reference_mean > 0 else None
    )
    if primary:
        summary["bonferroni_interval"] = intervals["bonferroni"]
        summary["bonferroni_level"] = bonferroni
        supported = intervals["bonferroni"][1] < 0
        summary["superiority_supported"] = bool(supported)
        summary["conclusion"] = (
            "improvement supported (Bonferroni interval below zero) within this model and panel"
            if supported
            else "improvement not established at the familywise level"
        )
    elif "noninferiority_margin_absolute" in spec:
        margin = spec["noninferiority_margin_absolute"]
        summary["noninferiority_established"] = bool(intervals["ci95"][1] < margin)
        summary["conclusion"] = (
            "noninferiority supported at the predeclared margin"
            if summary["noninferiority_established"]
            else "noninferiority not established"
        )
    else:
        upper, lower = intervals["ci95"][1], intervals["ci95"][0]
        summary["conclusion"] = (
            "95% interval below zero (secondary, not multiplicity-adjusted)"
            if upper < 0
            else "95% interval above zero: candidate worse"
            if lower > 0
            else "inconclusive (95% interval includes zero)"
        )
    return summary


def _tracking(result: dict) -> dict:
    """Evaluation-only RMS control error, computed after all controllers finished."""
    true = np.array(result["true_fields"])
    cadence = result["executed_config"]["cadence"]
    calibrations = result["calibrations"]
    controls = {
        "calibrated": np.tile(calibrations[0]["theta"], (len(true), 1)),
        "periodic": np.array([calibrations[t // cadence]["theta"] for t in range(len(true))]),
    }
    for name, tracker in result["trackers"].items():
        controls[name] = np.array(tracker["centres"])
    return {name: float(np.sqrt(np.mean((value - true) ** 2))) for name, value in controls.items()}


def analyze(results: list[dict], protocol: dict) -> dict:
    by_id = _validate(results, protocol)
    groups: dict[str, list[dict]] = {}
    for case in protocol["cases"]:
        groups.setdefault(case["group"], []).append(by_id[case["id"]])
    contrasts = [
        _contrast(spec, groups[spec["group"]], protocol, True) for spec in protocol["primary"]
    ] + [_contrast(spec, groups[spec["group"]], protocol, False) for spec in protocol["secondary"]]
    descriptive = {}
    for name, rows in groups.items():
        methods = rows[0]["methods"]
        subgroups = {"all": rows}
        if name == "latency":
            for latency in sorted({r["case"]["streaming"]["latency"] for r in rows}):
                subgroups[f"latency_{latency}"] = [
                    r for r in rows if r["case"]["streaming"]["latency"] == latency
                ]
        if name == "surface":
            for basis in ("Z", "X"):
                subgroups[f"basis_{basis}"] = [
                    r for r in rows if r["executed_config"]["basis"] == basis
                ]
        descriptive[name] = {}
        for label, subset in subgroups.items():
            failures = {m: int(sum(r["methods"][m]["errors"][-1] for r in subset)) for m in methods}
            readouts = int(sum(r["methods"]["standard"]["shots"] for r in subset))
            rms = [_tracking(r) for r in subset]
            descriptive[name][label] = {
                "cases": len(subset),
                "final_failures": failures,
                "readouts_per_method": readouts,
                "mean_final_error": {
                    m: float(np.mean([_final(r, m) for r in subset])) for m in methods
                },
                "rms_control_error": {k: float(np.mean([x[k] for x in rms])) for k in rms[0]},
                "probe_shots_per_case": {
                    k: float(np.mean([r["probe_shots"][k] for r in subset]))
                    for k in subset[0]["probe_shots"]
                },
            }
    edges = {}
    for name in ("heldout_noisy", "surface"):
        summaries = [
            s for r in groups[name] for s in r["learned_edges"].get("calibrated_learned", [])
        ]
        edges[name] = {
            "group_decodes": len(summaries),
            "median_time_edge_probability": float(np.median([s["median_time"] for s in summaries])),
            "median_pair_edge_probability": float(np.median([s["median_pair"] for s in summaries])),
            "decodes_with_correlated_edges": int(sum(s["correlated_edges"] > 0 for s in summaries)),
        }
    return {
        "study": protocol["name"],
        "protocol_sha256": protocol_digest(protocol),
        "cases": len(by_id),
        "commits": sorted({r["commit"] for r in results}),
        "primary": [c for c in contrasts if c["role"] == "primary"],
        "secondary": [c for c in contrasts if c["role"] == "secondary"],
        "groups": descriptive,
        "learned_edges": edges,
        "shots_used_total": int(sum(r["shots_used"] for r in results)),
    }


def _figure(summary: dict, path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    contrasts = summary["primary"] + summary["secondary"]
    fig, (left, right) = plt.subplots(
        1, 2, figsize=(12, 5.2), gridspec_kw={"width_ratios": [1.15, 1]}, dpi=160
    )
    for axis in (left, right):
        axis.spines[["top", "right"]].set_visible(False)
        axis.spines[["left", "bottom"]].set_color(GRAY)
        axis.tick_params(colors=MUTED, labelsize=8.5)
    labels = [f"{c['id']}  {c['candidate']} − {c['reference']}" for c in contrasts]
    y = np.arange(len(contrasts))[::-1]
    left.axvline(0, color=GRAY, lw=1)
    for row, contrast in zip(y, contrasts, strict=True):
        scale = 100
        low, high = (np.array(contrast["ci95"]) * scale).tolist()
        left.plot([low, high], [row, row], color=BLUE, lw=2, solid_capstyle="round")
        if "bonferroni_interval" in contrast:
            b_low, b_high = (np.array(contrast["bonferroni_interval"]) * scale).tolist()
            left.plot([b_low, b_high], [row, row], color=BLUE, lw=0.9, alpha=0.6)
        left.plot(contrast["mean_difference"] * scale, row, "o", color=BLUE, ms=7, mec="white")
        relative = contrast["relative_change"]
        if relative is not None:
            left.annotate(
                f"{relative:+.0%}",
                (1.02, row),
                xycoords=("axes fraction", "data"),
                va="center",
                fontsize=8.5,
                color=MUTED,
            )
    left.set_yticks(y, labels, fontsize=8.5, color=INK)
    left.set_xlabel(
        "Final logical error difference (percentage points); < 0 favours candidate",
        color=MUTED,
        fontsize=8.5,
    )
    left.set_title(
        "Paired contrasts: mean, 95% case-bootstrap interval\n"
        "(thin extension: Bonferroni interval for primaries; label = relative change)",
        color=INK,
        fontsize=10,
        loc="left",
    )
    methods = [
        "standard",
        "calibrated",
        "periodic",
        "streaming",
        "calibrated_learned",
        "streaming_learned",
        "oracle",
        "oracle_learned",
    ]
    groups = ["heldout_drift", "heldout_noisy", "heldout_drift_noisy"]
    width = 0.26
    positions = np.arange(len(methods))
    shades = ["#257de0", "#f47230", "#00b894"]
    for k, group in enumerate(groups):
        values = [summary["groups"][group]["all"]["mean_final_error"][m] * 100 for m in methods]
        right.barh(
            positions + (k - 1) * width,
            values,
            height=width - 0.03,
            color=shades[k],
            label={"heldout_drift": "drift", "heldout_noisy": "noisy q=0.02"}.get(
                group, "drift + q=0.01"
            ),
        )
    right.set_yticks(positions, methods, fontsize=8.5, color=INK)
    right.invert_yaxis()
    right.set_xscale("log")
    right.set_xlabel("Mean final logical error (%) — log scale", color=MUTED, fontsize=8.5)
    right.set_title(
        "Held-out groups: mean final logical error per method",
        color=INK,
        fontsize=10,
        loc="left",
        pad=26,
    )
    right.legend(
        frameon=False,
        fontsize=8.5,
        labelcolor=INK,
        loc="lower left",
        bbox_to_anchor=(0, 1.0),
        ncol=3,
        handlelength=1.2,
    )
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def write_report(results: list[dict], protocol: dict, out: Path) -> dict:
    summary = analyze(results, protocol)
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False))
    _figure(summary, out / "comparison.png")
    return summary


def compare_cloud(local: dict, cloud: dict) -> dict:
    """Execution check: a cloud reproduction against its local case (never inference)."""
    if local["case"] != cloud["case"] or local["protocol_sha256"] != cloud["protocol_sha256"]:
        raise ValueError("Cloud and local results describe different cases")
    methods = {}
    for name, values in local["methods"].items():
        remote = cloud["methods"][name]["errors"]
        methods[name] = {
            "local_final": values["errors"][-1],
            "cloud_final": remote[-1],
            "rounds_with_different_counts": int(
                sum(a != b for a, b in zip(values["errors"], remote, strict=True))
            ),
        }
    calibration = max(
        abs(a - b)
        for x, y in zip(local["calibrations"], cloud["calibrations"], strict=True)
        for a, b in zip(x["theta"], y["theta"], strict=True)
    )
    tracking = {
        name: float(
            np.max(
                np.abs(np.array(tracker["centres"]) - np.array(cloud["trackers"][name]["centres"]))
            )
        )
        for name, tracker in local["trackers"].items()
    }
    jobs = cloud.get("remote_jobs", [])
    return {
        "case": local["case"]["id"],
        "cloud_backend": cloud["backend"],
        "remote_jobs": len(jobs),
        "recorded_cost_usd": float(sum(float(j.get("cost") or 0) for j in jobs)),
        "methods": methods,
        "identical_final_counts": all(
            m["local_final"] == m["cloud_final"] for m in methods.values()
        ),
        "max_calibration_difference_rad": float(calibration),
        "max_tracker_centre_difference_rad": tracking,
    }
