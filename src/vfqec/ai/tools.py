"""The one tool registry behind the MCP server and the REST API.

Each tool has a JSON Schema for its input, a scope (``read`` or ``propose``) and a
handler. :func:`call` validates input strictly (unknown keys are refused), checks the
caller's scopes, runs the handler, scrubs the output and writes an audit entry. No tool
writes outside ``$VFQEC_AI_HOME``; the only ``propose`` tool queues a proposal there.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable

from vfqec.ai import audit, checks, fixes, monitor, notify, state
from vfqec.ai.safety import UNTRUSTED_NOTICE, clean, scrub

RISKS = ["info", "low", "medium", "high"]


class ToolError(Exception):
    """An expected failure whose message is safe to show the model."""


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    scope: str
    schema: dict
    handler: Callable[[state.Settings, dict], Any]
    read_only: bool = True


def _obj(properties: dict | None = None, required: list[str] | None = None) -> dict:
    return {
        "type": "object",
        "properties": properties or {},
        "required": required or [],
        "additionalProperties": False,
    }


def _status(settings, _args):
    last = monitor.last_report()
    return {
        "environment": checks.environment(),
        "roots": sorted(settings.roots),
        "network_lookups": settings.allow_network,
        "last_monitor_run": (
            {"generated_at": last["generated_at"], "overall": last["overall"]} if last else None
        ),
        "pending_proposals": len(fixes.list_proposals("pending")),
    }


def _run_checks(settings, args):
    return checks.run_all(settings, include_self_test=args.get("self_test", False))


def _scan(settings, args):
    return checks.crypto_inventory(
        settings, args["root"], args.get("min_risk", "medium"), args.get("limit", 50)
    )


def _events(_settings, args):
    return {"notifications": notify.recent(args.get("limit", 20))}


def _suggest(settings, _args):
    report = monitor.last_report() or checks.run_all(settings, include_self_test=False)
    return {"based_on": report["generated_at"], "suggestions": fixes.suggest(report)}


def _propose(settings, args):
    p = fixes.propose(
        settings,
        args["kind"],
        args.get("target", ""),
        args["reason"],
        args.get("patch"),
        source=args.get("_source", "tool"),
    )
    return {
        "id": p["id"],
        "status": p["status"],
        "change": p["change"],
        "next_step": "a person must run 'vfqec ai approve "
        + p["id"]
        + "' on this machine; you cannot approve it",
    }


def _proposals(_settings, args):
    keep = ("id", "created", "kind", "target", "change", "status", "source")
    rows = fixes.list_proposals(args.get("status"))
    return {"proposals": [{k: p.get(k) for k in keep} for p in rows[-50:]]}


TOOLS: dict[str, Tool] = {
    t.name: t
    for t in (
        Tool(
            "vfqec_status",
            "Install status",
            "Version, OpenSSL and algorithm support, configured root labels, the last "
            "monitoring result and the number of pending fix proposals.",
            "read",
            _obj(),
            _status,
        ),
        Tool(
            "vfqec_run_checks",
            "Run all health checks",
            "Runs environment, dependency, integrity, key-permission and crypto-inventory "
            "checks (and the cryptographic self-test if self_test is true, about two "
            "seconds). Returns statuses and metadata only.",
            "read",
            _obj({"self_test": {"type": "boolean", "default": False}}),
            _run_checks,
        ),
        Tool(
            "vfqec_self_test",
            "Cryptographic self-test",
            "Known-answer tests and OpenSSL-vs-reference checks for ML-KEM, ML-DSA, "
            "SLH-DSA, X-Wing, FrodoKEM and every hybrid suite.",
            "read",
            _obj(),
            lambda _s, _a: checks.self_test(),
        ),
        Tool(
            "vfqec_scan_crypto",
            "Find quantum-vulnerable crypto",
            "Scans one configured root (a label such as 'lab', or 'lab/certs') for RSA, "
            "ECC, DH and post-quantum use in code, configs, certificates and keys. Returns "
            "locations and algorithm metadata, never file contents.",
            "read",
            _obj(
                {
                    "root": {"type": "string", "maxLength": 256},
                    "min_risk": {"type": "string", "enum": RISKS, "default": "medium"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                },
                ["root"],
            ),
            _scan,
        ),
        Tool(
            "vfqec_check_keys",
            "Private key permissions",
            "Lists private keys under the roots that other users can read or that "
            "belong to another account. Reports modes only; never reads key contents out.",
            "read",
            _obj(),
            lambda s, _a: checks.keys(s),
        ),
        Tool(
            "vfqec_check_dependencies",
            "Dependency drift and advisories",
            "Compares installed packages with VFQEC's pinned versions; with network "
            "lookups enabled by the owner, also asks OSV for known advisories.",
            "read",
            _obj(),
            lambda s, _a: checks.dependencies(s),
        ),
        Tool(
            "vfqec_verify_integrity",
            "Verify the signed install manifest",
            "Checks the installed VFQEC files against a manifest signed with a post-quantum key.",
            "read",
            _obj(),
            lambda _s, _a: checks.integrity(),
        ),
        Tool(
            "vfqec_recent_events",
            "Recent alerts",
            "The latest monitoring notifications on this machine.",
            "read",
            _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}}),
            _events,
        ),
        Tool(
            "vfqec_suggest_fixes",
            "Suggested fixes",
            "Rule-based fix suggestions from the latest checks. Nothing is queued or changed.",
            "read",
            _obj(),
            _suggest,
        ),
        Tool(
            "vfqec_list_proposals",
            "Fix proposals",
            "Fix proposals and their status (pending, applied, approved, rejected).",
            "read",
            _obj(
                {
                    "status": {
                        "type": "string",
                        "enum": ["pending", "applied", "approved", "acknowledged", "rejected"],
                    }
                }
            ),
            _proposals,
        ),
        Tool(
            "vfqec_propose_fix",
            "Propose a fix for a person to approve",
            "Queues a fix proposal; nothing changes until the owner approves it on the "
            "machine with 'vfqec ai approve'. Kinds: restrict_key_permissions (target: a "
            "key path such as 'lab/keys/a.key'), patch (target: a directory label; patch: "
            "a unified diff the owner applies with git), advice (a note).",
            "propose",
            _obj(
                {
                    "kind": {"type": "string", "enum": sorted(fixes.KINDS)},
                    "target": {"type": "string", "maxLength": 512, "default": ""},
                    "reason": {"type": "string", "minLength": 1, "maxLength": 500},
                    "patch": {"type": "string", "maxLength": fixes.MAX_PATCH},
                },
                ["kind", "reason"],
            ),
            _propose,
            read_only=False,
        ),
    )
}

_TYPES = {
    "string": str,
    "integer": int,
    "boolean": bool,
    "object": dict,
}


def validate(schema: dict, args: Any) -> dict:
    """A strict validator for the small JSON Schema subset the tools use."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    props = schema.get("properties", {})
    unknown = sorted(set(args) - set(props))
    if unknown:
        raise ToolError("unknown arguments: " + ", ".join(clean(u, 40) for u in unknown))
    for name in schema.get("required", []):
        if name not in args:
            raise ToolError(f"missing argument: {name}")
    for name, value in args.items():
        spec = props[name]
        expected = _TYPES[spec["type"]]
        if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
            raise ToolError(f"{name} must be a {spec['type']}")
        if "enum" in spec and value not in spec["enum"]:
            raise ToolError(f"{name} must be one of {spec['enum']}")
        if isinstance(value, str):
            if len(value) > spec.get("maxLength", 4096) or len(value) < spec.get("minLength", 0):
                raise ToolError(f"{name} has the wrong length")
        if isinstance(value, int) and not isinstance(value, bool):
            if not spec.get("minimum", value) <= value <= spec.get("maximum", value):
                raise ToolError(f"{name} is out of range")
    return args


def describe(scopes: tuple[str, ...] = state.SCOPES) -> list[dict]:
    """Tool descriptions in MCP's ``tools/list`` shape (also usable for function calling)."""
    return [
        {
            "name": t.name,
            "title": t.title,
            "description": t.description,
            "inputSchema": t.schema,
            "annotations": {
                "title": t.title,
                "readOnlyHint": t.read_only,
                "destructiveHint": False,
                "idempotentHint": t.read_only,
                "openWorldHint": t.name == "vfqec_check_dependencies",
            },
        }
        for t in TOOLS.values()
        if t.scope in scopes
    ]


def _digest(args: dict) -> str:
    raw = json.dumps(args, sort_keys=True, ensure_ascii=True).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def call(
    name: str,
    args: Any,
    *,
    scopes: tuple[str, ...],
    source: str,
    settings: state.Settings | None = None,
) -> dict:
    """Run a tool. Returns ``{"ok": bool, "data" | "error": ...}``; never raises ToolError."""
    tool = TOOLS.get(name) if isinstance(name, str) else None
    shown = clean(name, 64)
    if tool is None:
        audit.record("tool-denied", tool=shown, source=source, reason="unknown tool")
        return {"ok": False, "error": f"unknown tool '{shown}'"}
    if tool.scope not in scopes:
        audit.record("tool-denied", tool=name, source=source, reason="scope")
        return {"ok": False, "error": f"this connection lacks the '{tool.scope}' scope"}
    settings = settings or state.Settings.load()
    try:
        clean_args = validate(tool.schema, args)
        data = tool.handler(settings, dict(clean_args, _source=source))
        result = {"ok": True, "data": scrub(data), "notice": UNTRUSTED_NOTICE}
    except (ToolError, state.AccessError, fixes.ProposalError) as exc:
        result = {"ok": False, "error": clean(str(exc), 300)}
    except Exception as exc:  # noqa: BLE001 - never leak tracebacks to a model
        result = {"ok": False, "error": f"internal error ({type(exc).__name__})"}
    audit.record(
        "tool-call",
        tool=name,
        source=clean(source, 40),
        args_sha256=_digest(args if isinstance(args, dict) else {}),
        ok=result["ok"],
    )
    return result
