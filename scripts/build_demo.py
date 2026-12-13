"""Build the public GitHub Pages demo using an explicit set of verified artifacts."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
BENCHMARK = ROOT / "benchmarks" / "E1-bluequbit"
OUT = ROOT / "build" / "pages"
# Real-time QEC studies: (benchmark folder, site folder, files to publish).
STUDIES = (
    (
        "S1-streaming",
        "s1",
        (
            "summary.json",
            "protocol.json",
            "comparison.png",
            "results.json.gz",
            "cloud-verification.json",
        ),
    ),
    ("H1-hardware", "h1", ("summary.json", "protocol.json", "raw-counts.json.gz")),
    ("Q1-mlkem", "q1", ("summary.json", "noise.png")),
    ("Q2-pqc-families", "q2", ("summary.json",)),
)


def copy_study(folder: str, target: str, names: tuple[str, ...]) -> None:
    """Verify a flat {filename: sha256} manifest, then copy the allowlisted files."""
    study = ROOT / "benchmarks" / folder
    manifest = json.loads((study / "manifest.json").read_text())
    for name, digest in manifest.items():
        if Path(name).name != name:
            raise ValueError("Invalid study artifact filename")
        if hashlib.sha256((study / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Study artifact checksum mismatch: {folder}/{name}")
    (OUT / target).mkdir()
    for name in names:
        if name not in manifest:
            raise ValueError(f"Unverified study artifact: {folder}/{name}")
        shutil.copy2(study / name, OUT / target / name)


def main(allow_draft: bool = False) -> None:
    """Check provenance and copy only website files and public benchmark artifacts."""
    result = json.loads((BENCHMARK / "result.json").read_text())
    if result["config"]["experiment"] != "E1" or len(result["remote_jobs"]) != 458:
        raise ValueError("Demo requires the verified E1 benchmark")
    if any(job["status"] != "complete" for job in result["remote_jobs"]):
        raise ValueError("Benchmark contains incomplete cloud jobs")
    for name, digest in json.loads((BENCHMARK / "checksums.json").read_text()).items():
        if hashlib.sha256((BENCHMARK / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Benchmark checksum mismatch: {name}")
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "data").mkdir(parents=True)
    (OUT / "reports").mkdir()
    for name in (
        "index.html",
        "styles.css",
        "app.js",
        "research.js",
        "realtime.js",
        "pqc.js",
        "favicon.svg",
    ):
        shutil.copy2(SITE / name, OUT / name)
    for name in ("result.json", "cloud-verification.json"):
        shutil.copy2(BENCHMARK / name, OUT / "data" / name)
    for name in ("report.pdf", "report.html"):
        shutil.copy2(BENCHMARK / name, OUT / "reports" / name)
    research = ROOT / "benchmarks" / "F1-fourier"
    manifest = json.loads((research / "manifest.json").read_text())
    if manifest["status"] != "complete" and not allow_draft:
        raise ValueError("Refusing to deploy unfinished research evidence")
    for name, entry in manifest["files"].items():
        if Path(name).name != name:
            raise ValueError("Invalid research artifact filename")
        if hashlib.sha256((research / name).read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError(f"Research artifact checksum mismatch: {name}")
    (OUT / "research").mkdir()
    for name in (
        "summary.json",
        "protocol.json",
        "cloud-verification.json",
        "manifest.json",
        "comparison.png",
        "report.html",
        "local-results.json.gz",
        "cloud-results.json.gz",
        "legacy-summary.json",
        "legacy-results.json.gz",
        "implementation.json",
        "PROTOCOL.md",
    ):
        if not (research / name).is_file() and allow_draft:
            continue
        shutil.copy2(research / name, OUT / "research" / name)
    for folder, target, names in STUDIES:
        copy_study(folder, target, names)
    (OUT / ".nojekyll").touch()
    print(f"Built public demo: {OUT.relative_to(ROOT)}")


def refresh_manifest(folder: str) -> None:
    """Rewrite a study's flat {filename: sha256} manifest after regenerating its files."""
    study = ROOT / "benchmarks" / folder
    if folder not in {f for f, _, _ in STUDIES} or not study.is_dir():
        raise ValueError(f"Unknown study folder: {folder}")
    files = sorted(p for p in study.iterdir() if p.is_file() and p.name != "manifest.json")
    manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (study / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Refreshed {len(manifest)} checksums in benchmarks/{folder}/manifest.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-draft", action="store_true", help="Local preview only")
    parser.add_argument("--refresh-manifest", metavar="FOLDER", help="e.g. Q1-mlkem")
    args = parser.parse_args()
    if args.refresh_manifest:
        refresh_manifest(args.refresh_manifest)
    else:
        main(args.allow_draft)
