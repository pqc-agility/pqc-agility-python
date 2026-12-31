"""The daily erasure job: erases the labels that nothing keeps any more (a retention period ended,
or the last legal hold was released), then clears their columns in the application's table.

Run it once a day from a scheduler (a cron entry, a Kubernetes CronJob, or a queue), with the
same environment as the service:

    python jobs.py process-due            # today (UTC)
    python jobs.py process-due 2031-12-31 # a given day, to test a retention period ending

Prints one line per label erased. Running it twice the same day does nothing the second time.
"""

from __future__ import annotations

import sys
import uuid

from pqc_agility import Actor

import app


def process_due(day: str) -> list[dict]:
    svc = app.Service()
    try:
        actor = Actor(actor_id=svc.actor_id, correlation_id=str(uuid.uuid7()), request_ref="DAILY-ERASURE")
        erased = svc.erasure.process_due(day, actor)
        with app.connect() as db, db.cursor() as cur:
            for e in erased:
                if e["org_id"] == svc.org:
                    # The hold or retention that deferred this label has ended: nothing holds the person.
                    app.clear_erased(cur, e["data_subject_id"], [e["key_label"]], person=True)
        return erased
    finally:
        svc.close()


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] != "process-due":
        raise SystemExit(__doc__)
    for e in process_due(sys.argv[2] if len(sys.argv) > 2 else app.today()):
        print(f"erased {e['key_label']} of {e['data_subject_id']} (request {e['request_id']})")
