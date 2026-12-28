"""Guards that keep VFQEC away from dependency code paths with open, unfixed advisories."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Pillow GHSA-rr9w-vmjp-9cg9: ImageMath divide/modulo can crash on crafted mode-I images.
# No fixed release exists yet, so the dependency audit ignores it on the condition that
# VFQEC never uses ImageMath. Remove this guard together with the ignore once fixed.
IMAGEMATH = re.compile(r"\bImageMath\b")


def test_vfqec_never_uses_pillow_imagemath():
    offenders = [
        str(path.relative_to(ROOT))
        for folder in ("src", "scripts")
        for path in (ROOT / folder).rglob("*.py")
        if IMAGEMATH.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []
