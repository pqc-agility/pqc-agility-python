"""The daily erasure job: erases the labels that nothing keeps any more (a retention period ended,
or the last legal hold was released), then clears their columns in the application's table.

Run it once a day from a scheduler (a cron entry, a Kubernetes CronJob, or a queue), with the
same environment as the service (no API token needed):

    python jobs.py process-due            # today, in erasure.time_zone of pqca.json (UTC by default)
    python jobs.py process-due 2026-12-30 # a missed day, to catch up; never a day after today

A day after today would erase data before its retention period ends, so the command refuses
one, and so does the library; the tests move time forward with
``process_due(day, simulate_future_date=True)``. Prints one line per label erased. Running it twice
the same day does nothing the second time.
"""

from __future__ import annotations

import datetime as dt
import sys
import uuid

from pqc_agility import Actor, PqcaError

import app


def erased(svc: app.Service, customer_id: str, column: str, stored: dict) -> bool:
    """Whether a stored value's per-person key is gone: it no longer opens (key_not_found)."""
    try:
        svc.engine.open_subject_field(app.TABLE, column, [customer_id], stored, data_subject_id=customer_id)
        return False
    except PqcaError as e:
        if e.reason == "key_not_found":
            return True
        raise


def sweep(svc: app.Service) -> int:
    """Clears the columns of every erased label in this tenant's rows whose erasure was requested.
    The library reports each erased label once (to one run of the job, for every tenant), so a run
    that failed half-way, or another tenant's job, would otherwise leave a blind index that still
    finds the person. Values still kept (a retention period) open and stay. Returns rows changed."""
    changed = 0
    with app.connect() as db, db.cursor() as cur:
        cur.execute("SELECT customer_id::text, email, tax_id FROM customer_records.customers "
                    "WHERE org_id = %s AND erased_at IS NOT NULL AND (email IS NOT NULL OR tax_id IS NOT NULL)",
                    (svc.org,))
        for cid, email, tax_id in cur.fetchall():
            labels = [label for label, column, stored in (("records-contact", "email", email),
                                                          ("records-kyc", "tax_id", tax_id))
                      if stored is not None and erased(svc, cid, column, stored)]
            if labels:
                app.clear_erased(cur, cid, labels)
                changed += 1
    return changed


def process_due(day: str | None = None, simulate_future_date: bool = False) -> list[dict]:
    """Erases what is due today (``day`` None: the library's today, in its configured time zone) or
    on a missed ``day``; refuses a day after today unless a test allows it."""
    svc = app.Service(serves_requests=False)
    try:
        actor = Actor(actor_id=svc.actor_id, correlation_id=str(uuid.uuid7()), request_ref="DAILY-ERASURE")
        if day is None:
            erased_labels = svc.erasure.process_due_today(actor)
        else:
            today = svc.erasure.today()
            if day > today and not simulate_future_date:
                zone = svc.erasure.time_zone() or "UTC"
                raise ValueError(f"{day} is after today ({today}, {zone}): that would erase data before "
                                 "its retention period ends")
            erased_labels = svc.erasure.process_due(day, actor, simulate_future_date=simulate_future_date)
        sweep(svc)
        return erased_labels
    finally:
        svc.close()


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] != "process-due":
        raise SystemExit(__doc__)
    day = None
    if len(sys.argv) > 2:
        try:
            day = dt.date.fromisoformat(sys.argv[2]).isoformat()
        except ValueError:
            print(f"expected a day as YYYY-MM-DD, not {sys.argv[2]!r}", file=sys.stderr)
            raise SystemExit(2)
    try:
        done = process_due(day)
    except ValueError as e:
        raise SystemExit(str(e))
    for e in done:
        print(f"erased {e['key_label']} of {e['data_subject_id']} (request {e['request_id']})")
