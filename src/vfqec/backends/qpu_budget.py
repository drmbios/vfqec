"""Persistent, fail-closed admission control for a small paid BlueQubit QPU campaign.

The user authorized spending the account balance on quantum hardware. This
guard adds its own aggregate cap, admits only single asynchronous ``quantum``
jobs whose fresh quote fits in the remaining cap, and freezes on any ambiguous
submission, unknown charge, charge above its quote, or insufficient funds. It
cannot reverse a provider charge after submission. No credentials, circuits,
HTTP bodies or exception messages are persisted.
"""

import json
import sqlite3
import uuid
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

from vfqec.backends.campaign_budget import CampaignBudgetError, _usd

HARD_CEILING_USD = Decimal("25")
STOP_STATES = {"NOT_ENOUGH_FUNDS": "insufficient_funds", "JOBS_LIMIT_EXCEEDED": "jobs_limit"}
# Final provider states (mirrors bluequbit.job_metadata_constants.JOB_TERMINAL_STATES).
TERMINAL_STATES = {"COMPLETED", "FAILED_VALIDATION", "CANCELED", "TERMINATED", *STOP_STATES}


class QuantumBudgetClient:
    def __init__(self, client, path, *, cap_usd: str, max_jobs: int):
        cap = _usd(cap_usd)
        if cap > HARD_CEILING_USD:
            raise CampaignBudgetError("QPU campaign authorization is at most USD 25")
        if not isinstance(max_jobs, int) or isinstance(max_jobs, bool) or max_jobs < 1:
            raise ValueError("max_jobs must be a positive integer")
        self.client, self.path = client, Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if type(client).__module__.startswith("bluequbit."):
            from bluequbit import http_utils

            http_utils.NUMBER_OF_RETRIES = 0
        with self._transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS campaign (id INTEGER PRIMARY KEY CHECK (id=1), "
                "cap_usd TEXT NOT NULL, max_jobs INTEGER NOT NULL, halted_reason TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS jobs (reservation_id TEXT PRIMARY KEY, "
                "label TEXT UNIQUE NOT NULL, job_id TEXT UNIQUE, estimated_usd TEXT NOT NULL, "
                "actual_usd TEXT, status TEXT NOT NULL, run_status TEXT)"
            )
            db.execute(
                "INSERT OR IGNORE INTO campaign(id,cap_usd,max_jobs) VALUES (1,?,?)",
                (str(cap), max_jobs),
            )
            row = db.execute("SELECT cap_usd,max_jobs FROM campaign").fetchone()
            if _usd(row[0]) != cap or row[1] != max_jobs:
                raise CampaignBudgetError("Cannot change an existing campaign's authorization")
            if db.execute("SELECT 1 FROM jobs WHERE status IN ('reserved','uncertain')").fetchone():
                db.execute(
                    "UPDATE campaign SET halted_reason=COALESCE(halted_reason,"
                    "'unreconciled_submission') WHERE id=1"
                )

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def halted(self) -> str | None:
        with self._transaction() as db:
            return db.execute("SELECT halted_reason FROM campaign").fetchone()[0]

    def _halt(self, reason: str) -> None:
        with self._transaction() as db:
            db.execute(
                "UPDATE campaign SET halted_reason=COALESCE(halted_reason,?) WHERE id=1", (reason,)
            )

    def job_id(self, label: str) -> str | None:
        with self._transaction() as db:
            row = db.execute("SELECT job_id FROM jobs WHERE label=?", (label,)).fetchone()
            return row[0] if row else None

    def submit(self, label: str, circuit, shots: int):
        """Submit one labelled circuit once; a label already submitted is never resent."""
        if isinstance(circuit, (list, tuple)):
            raise CampaignBudgetError("Submit one circuit per call")
        if self.job_id(label):
            raise CampaignBudgetError("Label already submitted")
        if self.halted():
            raise CampaignBudgetError("Campaign is frozen; inspect its budget ledger")
        estimate = self.client.estimate(circuit, device="quantum")
        if getattr(estimate, "error_message", None):
            raise CampaignBudgetError("Provider rejected the circuit during quoting")
        estimated = _usd(getattr(estimate, "estimated_cost", None))
        reservation = uuid.uuid4().hex
        with self._transaction() as db:
            policy = db.execute("SELECT * FROM campaign").fetchone()
            jobs = db.execute("SELECT * FROM jobs").fetchall()
            if policy["halted_reason"]:
                raise CampaignBudgetError("Campaign is frozen; inspect its budget ledger")
            if len(jobs) >= policy["max_jobs"]:
                raise CampaignBudgetError("Aggregate provider-job limit exhausted")
            committed = sum((_usd(r["actual_usd"] or r["estimated_usd"]) for r in jobs), Decimal(0))
            if committed + estimated > _usd(policy["cap_usd"]):
                raise CampaignBudgetError("Aggregate USD authorization exhausted")
            db.execute(
                "INSERT INTO jobs(reservation_id,label,estimated_usd,status) "
                "VALUES (?,?,?,'reserved')",
                (reservation, label, str(estimated)),
            )
        try:
            job = self.client.run(
                circuit, device="quantum", shots=shots, asynchronous=True, job_name=label
            )
            job_id = getattr(job, "job_id", None)
            if not isinstance(job_id, str) or not job_id:
                raise CampaignBudgetError("Provider returned no single job identifier")
        except Exception:
            with self._transaction() as db:
                db.execute(
                    "UPDATE jobs SET status='uncertain' WHERE reservation_id=?", (reservation,)
                )
                db.execute("UPDATE campaign SET halted_reason='ambiguous_submission' WHERE id=1")
            raise CampaignBudgetError(
                "Submission outcome uncertain; campaign frozen without resubmission"
            ) from None
        with self._transaction() as db:
            db.execute(
                "UPDATE jobs SET job_id=?,status='submitted',run_status=? WHERE reservation_id=?",
                (job_id, getattr(job, "run_status", None), reservation),
            )
        self._check_status(job_id, getattr(job, "run_status", None))
        return job_id

    def _check_status(self, job_id: str, status: str | None) -> None:
        if status in STOP_STATES:
            with self._transaction() as db:
                db.execute(
                    "UPDATE jobs SET run_status=?,actual_usd='0',status='settled' WHERE job_id=?",
                    (status, job_id),
                )
            self._halt(STOP_STATES[status])

    def settle(self, job_id: str, timeout: float | None = None):
        """Wait for one job, record its actual cost and terminal status, and return it."""
        with self._transaction() as db:
            row = db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        if row is None:
            raise CampaignBudgetError("Job is not registered in this campaign")
        result = self.client.wait(job_id, timeout=timeout)
        status = getattr(result, "run_status", None)
        if status in STOP_STATES:
            self._check_status(job_id, status)
            return result
        if status not in TERMINAL_STATES:
            # Still pending (e.g. the wait timed out): keep the reserved quote counted.
            with self._transaction() as db:
                db.execute("UPDATE jobs SET run_status=? WHERE job_id=?", (status, job_id))
            return result
        cost = getattr(result, "cost", None)
        try:
            # Only the provider's refusals are known to be free. Any other terminal job,
            # including FAILED or CANCELED ones that may have run, must report its charge.
            actual = _usd(cost)
        except CampaignBudgetError:
            self._halt("unknown_actual_cost")
            raise CampaignBudgetError("Unknown actual charge; campaign frozen") from None
        with self._transaction() as db:
            db.execute(
                "UPDATE jobs SET actual_usd=?,status='settled',run_status=? WHERE job_id=?",
                (str(actual), status, job_id),
            )
        if actual > _usd(row["estimated_usd"]):
            self._halt("actual_exceeded_quote")
        return result

    def summary(self) -> dict:
        with self._transaction() as db:
            policy = dict(db.execute("SELECT * FROM campaign").fetchone())
            jobs = [dict(r) for r in db.execute("SELECT * FROM jobs ORDER BY rowid")]
        actual = sum(
            (_usd(r["actual_usd"]) for r in jobs if r["actual_usd"] is not None), Decimal(0)
        )
        result = {
            "cap_usd": policy["cap_usd"],
            "max_jobs": policy["max_jobs"],
            "provider_calls_admitted": len(jobs),
            "actual_usd": str(actual),
            "unsettled_jobs": sum(r["actual_usd"] is None for r in jobs),
            "halted_reason": policy["halted_reason"],
            "jobs": [{k: v for k, v in r.items() if k != "reservation_id"} for r in jobs],
        }
        json.dumps(result, allow_nan=False)
        return result


def reconcile_uncertain(guard: QuantumBudgetClient, label: str, job_id: str, run_status: str):
    """Record what the provider reports for a submission the guard marked uncertain.

    Only a submission that never ran (insufficient funds or job limit) may be closed
    at USD 0. The campaign stays frozen; the reason records the reconciled outcome.
    """
    if run_status not in STOP_STATES:
        raise CampaignBudgetError("Only refused submissions can be reconciled at zero cost")
    with guard._transaction() as db:
        row = db.execute("SELECT * FROM jobs WHERE label=?", (label,)).fetchone()
        if row is None or row["status"] != "uncertain":
            raise CampaignBudgetError("No uncertain submission with that label")
        db.execute(
            "UPDATE jobs SET job_id=?,status='settled',actual_usd='0',run_status=? WHERE label=?",
            (job_id, run_status, label),
        )
        db.execute(
            "UPDATE campaign SET halted_reason=? WHERE id=1",
            (f"{STOP_STATES[run_status]} (ambiguous submission reconciled with provider)",),
        )
