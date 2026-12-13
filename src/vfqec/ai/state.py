"""Where VFQEC's AI tooling keeps its settings, and how it touches files safely.

Everything lives in ``$VFQEC_AI_HOME`` (default ``~/.vfqec-ai``), a directory only its
owner can open. Files there are written atomically with mode 600.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

HOME_ENV = "VFQEC_AI_HOME"
SCOPES = ("read", "propose")
_LABEL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_")


class AccessError(ValueError):
    """A request named something outside what the settings allow."""


def home() -> Path:
    path = Path(os.getenv(HOME_ENV) or Path.home() / ".vfqec-ai")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def write_private(path: Path, data: bytes) -> None:
    """Atomically replace ``path`` with ``data``, readable only by its owner."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def append_private(path: Path, line: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


@dataclass
class Settings:
    """``roots`` maps a short label to a directory the tools may read."""

    roots: dict[str, str] = field(default_factory=dict)
    allow_network: bool = False  # OSV advisory lookups; sends package names and versions
    webhook_url: str = ""
    allowed_hosts: list[str] = field(default_factory=lambda: ["127.0.0.1", "localhost", "[::1]"])
    allowed_origins: list[str] = field(default_factory=list)
    max_findings: int = 200

    @classmethod
    def load(cls) -> Settings:
        data = read_json(home() / "settings.json", {})
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def save(self) -> None:
        write_private(
            home() / "settings.json", (json.dumps(asdict(self), indent=2) + "\n").encode()
        )

    def add_root(self, label: str, directory: str | os.PathLike) -> None:
        if not label or len(label) > 32 or not set(label) <= _LABEL_CHARS:
            raise AccessError("root labels use a-z, 0-9, - and _ (at most 32 characters)")
        path = Path(directory).expanduser().resolve()
        if not path.is_dir():
            raise AccessError(f"{path} is not a directory")
        if path == Path(path.anchor):
            raise AccessError("refusing to expose a whole filesystem")
        self.roots[label] = str(path)

    def resolve(self, reference: str) -> tuple[str, Path, Path]:
        """Map ``label`` or ``label/sub/dir`` to ``(label, root, path)`` inside that root.

        Tools receive labels, never raw paths, so a model cannot name ``/etc`` or ``~``.
        Symlinks are resolved first and the result must stay inside the root.
        """
        if not isinstance(reference, str) or len(reference) > 512 or "\x00" in reference:
            raise AccessError("invalid root reference")
        label, _, rest = reference.strip().partition("/")
        if label not in self.roots:
            raise AccessError(f"unknown root '{label[:32]}'; known: {sorted(self.roots)}")
        root = Path(self.roots[label]).resolve()
        parts = [p for p in rest.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts) or (rest and Path(rest).is_absolute()):
            raise AccessError("paths must stay inside the root")
        path = root.joinpath(*parts).resolve()
        if path != root and root not in path.parents:
            raise AccessError("paths must stay inside the root")
        return label, root, path

    def label_path(self, label: str, root: Path, path: Path) -> str:
        """How a file is shown to a model: ``label/relative/path``."""
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        return label if rel in ("", ".") else f"{label}/{rel}"
