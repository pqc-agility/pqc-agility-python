"""The sample's tests, against PostgreSQL (run.sh sets the environment): the API, the security
headers, and a customer's way through a legal hold, an erasure request, and the daily job before
and after the retention period ends."""

import datetime as dt
import os
import subprocess
import sys
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app
import jobs

AUTH = {"Authorization": f"Bearer {os.environ['SAMPLE_API_TOKEN']}"}
ALICE = {"display_name": "Alice Example", "email": "Alice@Example.com", "tax_id": "ABCDE1234F"}


class CustomerRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app.app)
        cls.client.__enter__()  # runs the startup: opens the library's handles

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def create(self, **changes) -> dict:
        r = self.client.post("/customers", json={**ALICE, **changes}, headers=AUTH)
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def get(self, customer_id: str) -> dict:
        r = self.client.get(f"/customers/{customer_id}", headers=AUTH)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def find(self, email: str) -> list:
        r = self.client.post("/customers/search", json={"email": email}, headers=AUTH)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["customer_ids"]

    def test_tokens_and_headers(self):
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        for name, value in [("cache-control", "no-store"), ("x-content-type-options", "nosniff"),
                            ("x-frame-options", "DENY"), ("referrer-policy", "no-referrer")]:
            self.assertEqual(r.headers[name], value)
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        for headers in [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic x"}]:
            r = self.client.post("/customers/search", json={"email": "a@b.c"}, headers=headers)
            self.assertEqual(r.status_code, 401)
            self.assertEqual(r.headers["www-authenticate"], "Bearer")
            self.assertEqual(r.json()["title"], "unauthorized")
        self.assertEqual(self.client.get("/docs").status_code, 404)  # no pages that load CDN scripts

    def test_invalid_input_names_fields_not_values(self):
        r = self.client.post("/customers", json={**ALICE, "email": "not-an-email", "extra": "SECRET-1"}, headers=AUTH)
        self.assertEqual(r.status_code, 422)
        self.assertEqual(r.json()["fields"], ["email", "extra"])
        self.assertNotIn("SECRET-1", r.text)
        self.assertNotIn("not-an-email", r.text)
        self.assertEqual(self.client.get("/customers/not-a-uuid", headers=AUTH).status_code, 422)
        r = self.client.post("/customers", content=b'{"display_name": ', headers={**AUTH, "Content-Type": "application/json"})
        self.assertEqual((r.status_code, r.json()["title"]), (422, "invalid_json"))
        self.assertEqual(self.client.get(f"/customers/{app.uuid.uuid7()}", headers=AUTH).status_code, 404)

    def test_protect_search_open(self):
        created = self.create(email="bob@example.com", tax_id="BOBTX1")
        customer = created["customer_id"]
        today = dt.datetime.now(dt.UTC).date()
        self.assertEqual(created["kyc_kept_until"], app.years_after(today, 5).isoformat())
        self.assertEqual(self.find("  BOB@example.com "), [customer])  # the policy normalizes case and spaces
        self.assertEqual(self.get(customer), {"customer_id": customer, "display_name": "Alice Example",
                                              "email": "bob@example.com", "tax_id": "BOBTX1",
                                              "erasure_requested": False})
        # The stored values are ciphertext, not the plaintext.
        with app.connect() as db:
            row = db.execute("SELECT email::text, tax_id::text FROM customer_records.customers WHERE customer_id = %s",
                             (customer,)).fetchone()
        self.assertNotIn("bob@example.com", row[0])
        self.assertNotIn("BOBTX1", row[1])

    def test_hold_erasure_and_retention(self):
        customer = self.create(email="carol@example.com")["customer_id"]

        # A legal hold keeps everything: the request is recorded, nothing is erased.
        r = self.client.post(f"/customers/{customer}/legal-holds", json={"reason": "Litigation LH-7", "case_ref": "LH-7"},
                             headers=AUTH)
        self.assertEqual(r.status_code, 201, r.text)
        hold = r.json()["legal_hold_id"]
        r = self.client.post(f"/customers/{customer}/erasure", json={"request_ref": "DSR-7"}, headers=AUTH)
        self.assertEqual(r.status_code, 202, r.text)
        self.assertEqual(r.json()["erased"], [])
        self.assertTrue(all(d["legal_hold"] for d in r.json()["deferred"]))
        self.assertEqual(self.get(customer)["email"], "carol@example.com")
        self.assertEqual(self.get(customer)["display_name"], "Alice Example")
        self.assertTrue(self.get(customer)["erasure_requested"])

        # Released, the daily job erases the contact data; the KYC data waits for its retention.
        r = self.client.delete(f"/customers/{customer}/legal-holds/{hold}", headers=AUTH)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.delete(f"/customers/{customer}/legal-holds/{hold}", headers=AUTH).status_code, 404)
        jobs.process_due(app.today())
        record = self.get(customer)
        self.assertEqual((record["email"], record["display_name"], record["erasure_requested"]),
                         (None, "[erased]", True))
        self.assertEqual(record["tax_id"], "ABCDE1234F")
        self.assertEqual(self.find("carol@example.com"), [])

        # The day after the retention period ends, the job erases the rest.
        until = dt.date.fromisoformat(app.years_after(dt.datetime.now(dt.UTC).date(), 5).isoformat())
        # Moving time forward needs erasure.allow_simulated_dates, set here for the test only.
        with mock.patch.dict(app.CONFIG, {"erasure": {"allow_simulated_dates": True}}):
            jobs.process_due((until + dt.timedelta(days=1)).isoformat(), simulate_future_date=True)
        self.assertIsNone(self.get(customer)["tax_id"])

    def test_erasure_without_hold(self):
        customer = self.create(email="dave@example.com")["customer_id"]
        r = self.client.post(f"/customers/{customer}/erasure", json={"request_ref": "DSR-8"}, headers=AUTH)
        self.assertEqual(r.status_code, 202, r.text)
        self.assertEqual(r.json()["erased"], ["records-contact"])
        self.assertEqual([(d["key_label"], d["legal_hold"]) for d in r.json()["deferred"]], [("records-kyc", False)])
        record = self.get(customer)
        self.assertEqual((record["email"], record["display_name"], record["tax_id"]),
                         (None, "[erased]", "ABCDE1234F"))
        self.assertEqual(self.find("dave@example.com"), [])

    def test_sweep_clears_what_a_failed_cleanup_left(self):
        # The library reports an erased label once; if the application's cleanup then fails, the
        # daily job's sweep still clears the row, so the blind index no longer finds the person.
        customer = self.create(email="erin@example.com")["customer_id"]
        with app.connect() as db:
            left = db.execute("SELECT email, email_bi FROM customer_records.customers WHERE customer_id = %s",
                              (customer,)).fetchone()
        r = self.client.post(f"/customers/{customer}/erasure", json={"request_ref": "DSR-9"}, headers=AUTH)
        self.assertEqual(r.json()["erased"], ["records-contact"])
        with app.connect() as db:  # as if the cleanup had failed
            db.execute("UPDATE customer_records.customers SET email = %s, email_bi = %s, display_name = 'Erin' "
                       "WHERE customer_id = %s", (app.Jsonb(left[0]), left[1], customer))
        self.assertEqual(self.find("erin@example.com"), [customer])
        jobs.process_due(app.today())
        self.assertEqual(self.find("erin@example.com"), [])
        record = self.get(customer)
        self.assertEqual((record["email"], record["display_name"], record["tax_id"]), (None, "[erased]", "ABCDE1234F"))

    def test_job_refuses_a_day_after_today(self):
        tomorrow = (dt.datetime.now(dt.UTC).date() + dt.timedelta(days=1)).isoformat()
        r = subprocess.run([sys.executable, "jobs.py", "process-due", tomorrow], capture_output=True, text=True,
                           cwd=os.path.dirname(os.path.abspath(__file__)))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("after today", r.stderr)
        r = subprocess.run([sys.executable, "jobs.py", "process-due", "2026-13-01"], capture_output=True, text=True,
                           cwd=os.path.dirname(os.path.abspath(__file__)))
        self.assertEqual(r.returncode, 2)
        self.assertIn("YYYY-MM-DD", r.stderr)
        self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
