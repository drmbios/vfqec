"""Watch an install: run the checks, compare with the last run, notify on changes."""

from __future__ import annotations

import json
import time

from vfqec.ai import audit, checks, notify, state

LEVEL = {"ok": "info", "skipped": "info", "warn": "warning", "fail": "critical"}


def _findings(report: dict) -> set[tuple]:
    for c in report.get("checks", []):
        if c["check"] == "crypto_inventory":
            return {
                (f["path"], f.get("line"), f["primitive"], f["risk"])
                for f in c["details"].get("findings", [])
                if f["risk"] in ("high", "medium")
            }
    return set()


def diff(previous: dict, current: dict) -> list[dict]:
    before = {c["check"]: c for c in previous.get("checks", [])}
    events = []
    for c in current["checks"]:
        old = before.get(c["check"])
        if old is None or old["status"] != c["status"]:
            events.append(
                {
                    "check": c["check"],
                    "from": old["status"] if old else None,
                    "to": c["status"],
                    "summary": c["summary"],
                }
            )
    new = sorted(_findings(current) - _findings(previous))
    if new:
        events.append(
            {
                "check": "crypto_inventory",
                "new_findings": [
                    {"path": p, "line": n, "primitive": a, "risk": r} for p, n, a, r in new[:20]
                ],
                "count": len(new),
            }
        )
    return events


def run_once(
    settings: state.Settings, *, include_self_test: bool = True, send: bool = True, post=None
) -> dict:
    current = checks.run_all(settings, include_self_test=include_self_test)
    path = state.home() / "last-report.json"
    previous = state.read_json(path, None)
    if previous is None:
        events = [
            {"check": c["check"], "from": None, "to": c["status"], "summary": c["summary"]}
            for c in current["checks"]
            if c["status"] in ("warn", "fail")
        ]
    else:
        events = diff(previous, current)
    state.write_private(path, (json.dumps(current, indent=2) + "\n").encode())
    audit.record("monitor-run", overall=current["overall"], events=len(events))
    delivered = None
    if events and send:
        worst = max((e.get("to") or "warn" for e in events), key=checks.STATUS_ORDER.get)
        level = LEVEL.get(worst, "warning")
        delivered = notify.notify(
            settings,
            f"VFQEC {current['overall']}: {len(events)} change(s)",
            level,
            events,
            post=post,
        )
    return {"report": current, "events": events, "delivered": delivered}


def last_report() -> dict | None:
    return state.read_json(state.home() / "last-report.json", None)


def watch(
    settings: state.Settings,
    interval: int,
    *,
    cycles: int | None = None,
    include_self_test: bool = True,
) -> None:  # pragma: no cover - long-running loop
    done = 0
    while cycles is None or done < cycles:
        run_once(settings, include_self_test=include_self_test)
        done += 1
        if cycles is None or done < cycles:
            time.sleep(max(60, interval))
