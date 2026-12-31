"""A small customer-records service with FastAPI: protected fields, search by blind index, and
erasure with retention and legal holds.

- ``POST /customers`` protects the email and the tax ID under the customer's own keys and records
  a retention rule: KYC data is kept five years (anti-money-laundering record keeping).
- ``GET /customers/{id}`` opens them; ``POST /customers/search`` finds customers by email (in the
  body, so the address stays out of access logs).
- ``POST /customers/{id}/legal-holds`` and ``DELETE .../legal-holds/{hold_id}`` hold and release.
- ``POST /customers/{id}/erasure`` erases what nothing keeps; the rest waits for ``jobs.py``.

Every route but ``/health`` needs ``Authorization: Bearer <SAMPLE_API_TOKEN>``. The library runs
as two database users: the application (``PQCA_DB_*``) and the erasure operator
(``PQCA_ERASE_*``). In production the erasure part is usually its own service.

Run: ``uvicorn app:app --no-server-header`` (see README). ``pqca.json`` uses the development profile and
key store, for test data only: see the README before using it with real data.
"""

from __future__ import annotations

import datetime as dt
import hmac
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Optional

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, StringConstraints

from pqc_agility import Actor, Engine, Erasure, PqcaError

TABLE = "customers"  # the table name in the field policies (setup.py)
KYC_RETENTION_YEARS = 5
CONFIG = json.loads((Path(__file__).parent / "pqca.json").read_text())
log = logging.getLogger("customer-records")

# Which columns each key label protects: cleared once the label is erased for a person.
COLUMNS_OF_LABEL = {"records-contact": ("email", "email_bi"), "records-kyc": ("tax_id",)}

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Email = Annotated[str, StringConstraints(strip_whitespace=True, max_length=254, pattern=r"^[^@\s]+@[^@\s]+$")]
TaxId = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=32, pattern=r"^[A-Za-z0-9-]+$")]
# Case references and hold reasons go into audit records: no personal data.
Reference = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,64}$")]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class NewCustomer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: Name
    email: Email
    tax_id: TaxId


class HoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: Reason
    case_ref: Reference


class EmailSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Annotated[str, StringConstraints(min_length=3, max_length=254)]


class ErasureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_ref: Reference


class Service:
    """What the process holds: settings, and the library's handles (opened once, at startup)."""

    def __init__(self, serves_requests: bool = True) -> None:
        if serves_requests:  # the daily job takes no requests and needs no token
            self.token = os.environ["SAMPLE_API_TOKEN"].encode()
            if len(self.token) < 32:
                raise SystemExit("SAMPLE_API_TOKEN must be at least 32 characters")
        if CONFIG["profile"] == "development":
            log.warning("pqca.json uses the development profile and key store: for test data only")
        self.org = str(uuid.UUID(os.environ["SAMPLE_ORG_ID"]))
        self.actor_id = str(uuid.UUID(os.environ["SAMPLE_ACTOR_ID"]))  # who this token acts as
        self.engine = Engine(CONFIG)
        self.erasure = Erasure({**CONFIG, "database": {**CONFIG["database"], "env_prefix": "PQCA_ERASE"}})

    def close(self) -> None:
        self.engine.close()
        self.erasure.close()


def connect() -> psycopg.Connection:
    """The application's own connection for its table: the application's database user, over
    verified TLS (a real service would use a connection pool)."""
    env = lambda k, default=None: os.environ.get(f"PQCA_DB_{k}", default)  # noqa: E731
    return psycopg.connect(
        host=env("HOST"), port=env("PORT", "5432"), dbname=env("DATABASE", "pqca"), user=env("USER"),
        password=env("PASSWORD"), sslmode="verify-full", sslrootcert=env("CA_FILE"), connect_timeout=10,
    )


def today() -> str:
    """Today's UTC date (the tests' reference; the service asks the library, ``svc.erasure.today()``,
    which follows ``erasure.time_zone`` in pqca.json)."""
    return dt.datetime.now(dt.UTC).date().isoformat()


def years_after(day: dt.date, years: int) -> dt.date:
    try:
        return day.replace(year=day.year + years)
    except ValueError:  # 29 February
        return day.replace(year=day.year + years, day=28)


def clear_erased(cur: psycopg.Cursor, customer_id: str, labels: list[str]) -> None:
    """After an erasure: the erased labels' columns (their values no longer open, and a blind
    index would still find the row). With the contact label goes the plain personal data: a legal
    hold defers every label, so once the contact label is erased nothing holds the person."""
    columns = [c for label in labels for c in COLUMNS_OF_LABEL.get(label, ())]
    sets = [f"{c} = NULL" for c in columns]
    if "records-contact" in labels:
        sets.append("display_name = '[erased]'")
    if sets:
        cur.execute(f"UPDATE customer_records.customers SET {', '.join(sets)}, row_version = row_version + 1 "
                    "WHERE customer_id = %s", (customer_id,))


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.service = Service()
    try:
        yield
    finally:
        app.state.service.close()


# No interactive documentation pages: they load scripts from a CDN. The OpenAPI description stays.
app = FastAPI(title="customer-records sample", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def headers(request: Request, call_next) -> Response:
    request.state.correlation_id = str(uuid.uuid7())
    response = await call_next(request)
    response.headers.update({
        "Cache-Control": "no-store",  # responses carry personal data
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Resource-Policy": "same-origin",
        "X-Correlation-Id": request.state.correlation_id,
    })
    return response


def problem(request: Request, status: int, title: str) -> JSONResponse:
    return JSONResponse({"title": title, "correlation_id": request.state.correlation_id}, status_code=status)


@app.exception_handler(PqcaError)
async def library_error(request: Request, e: PqcaError) -> JSONResponse:
    # The reason is a stable code; it goes to the log with the correlation id, not the detail (it
    # may name values). signature_invalid or subject_key_mismatch there can mean a changed row.
    log.warning("library error %s (correlation id %s)", e.reason, request.state.correlation_id)
    status = {"invalid_input": 422, "invalid_request": 422, "not_found": 404, "transition_not_allowed": 409,
              "store_unavailable": 503}.get(e.reason, 500)
    return problem(request, status, e.reason if status < 500 or status == 503 else "internal_error")


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, e: StarletteHTTPException) -> JSONResponse:
    response = problem(request, e.status_code, str(e.detail) if e.status_code < 500 else "internal_error")
    response.headers.update(e.headers or {})
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request: Request, e: RequestValidationError) -> JSONResponse:
    # Field names only: the rejected values may be personal data. A body that is not JSON has no
    # fields (its error location is a character offset).
    if any(err["type"] == "json_invalid" for err in e.errors()):
        return JSONResponse({"title": "invalid_json", "correlation_id": request.state.correlation_id},
                            status_code=422)
    fields = sorted({".".join(str(p) for p in err["loc"][1:]) for err in e.errors()})
    return JSONResponse({"title": "invalid_input", "fields": fields, "correlation_id": request.state.correlation_id},
                        status_code=422)


def service(request: Request) -> Service:
    return request.app.state.service


def caller(request: Request, svc: Annotated[Service, Depends(service)]) -> Actor:
    """The bearer token, compared in constant time; the actor recorded in the audit trail."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(token.encode(), svc.token):
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    return Actor(actor_id=svc.actor_id, correlation_id=request.state.correlation_id)


Svc = Annotated[Service, Depends(service)]
Caller = Annotated[Actor, Depends(caller)]


def with_ref(actor: Actor, ref: str) -> Actor:
    return Actor(actor_id=actor.actor_id, correlation_id=actor.correlation_id, request_ref=ref)


def existing(cur: psycopg.Cursor, svc: Service, customer_id: uuid.UUID) -> tuple:
    cur.execute("SELECT customer_id::text, display_name, email, tax_id, erased_at FROM customer_records.customers "
                "WHERE customer_id = %s AND org_id = %s", (customer_id, svc.org))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(404, "not_found")
    return row


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/customers", status_code=201)
def create_customer(body: NewCustomer, svc: Svc, actor: Caller) -> dict:
    customer = str(uuid.uuid7())  # also the data subject
    email = svc.engine.protect_subject_field(TABLE, "email", [customer], body.email.encode(),
                                             data_subject_id=customer, org_id=svc.org)
    tax_id = svc.engine.protect_subject_field(TABLE, "tax_id", [customer], body.tax_id.encode(),
                                              data_subject_id=customer, org_id=svc.org)
    # Before the row exists: a rule without a row is harmless, a row without its rule is not.
    until = years_after(dt.date.fromisoformat(svc.erasure.today()), KYC_RETENTION_YEARS).isoformat()
    svc.erasure.set_retention(customer, "AML record keeping", with_ref(actor, "KYC-RETENTION"), org_id=svc.org,
                              key_label="records-kyc", until=until)
    with connect() as db:
        db.execute("INSERT INTO customer_records.customers (customer_id, org_id, display_name, email, email_bi, tax_id) "
                   "VALUES (%s, %s, %s, %s, %s, %s)",
                   (customer, svc.org, body.display_name, Jsonb(email), email["blind_index"], Jsonb(tax_id)))
    return {"customer_id": customer, "kyc_kept_until": until}


@app.post("/customers/search")
def find_customers(body: EmailSearch, svc: Svc, actor: Caller) -> dict:
    # A POST body, not a query string: access logs and proxies record URLs, not bodies.
    search = svc.engine.blind_index_query(TABLE, "email", body.email, org_id=svc.org)
    with connect() as db:
        rows = db.execute("SELECT customer_id::text FROM customer_records.customers "
                          "WHERE org_id = %s AND email_bi = ANY(%s) ORDER BY customer_id", (svc.org, search)).fetchall()
    return {"customer_ids": [r[0] for r in rows]}


@app.get("/customers/{customer_id}")
def get_customer(customer_id: uuid.UUID, svc: Svc, actor: Caller) -> dict:
    with connect() as db, db.cursor() as cur:
        cid, name, email, tax_id, erased_at = existing(cur, svc, customer_id)

    def opened(column: str, stored: Optional[dict]) -> Optional[str]:
        if stored is None:
            return None
        try:
            return svc.engine.open_subject_field(TABLE, column, [cid], stored, data_subject_id=cid).decode()
        except PqcaError as e:
            if e.reason == "key_not_found":  # the person's key was destroyed: erased
                return None
            raise

    return {"customer_id": cid, "display_name": name, "email": opened("email", email),
            "tax_id": opened("tax_id", tax_id), "erasure_requested": erased_at is not None}


@app.post("/customers/{customer_id}/legal-holds", status_code=201)
def place_hold(customer_id: uuid.UUID, body: HoldRequest, svc: Svc, actor: Caller) -> dict:
    with connect() as db, db.cursor() as cur:
        existing(cur, svc, customer_id)
    hold = svc.erasure.set_legal_hold(str(customer_id), body.reason, with_ref(actor, body.case_ref), org_id=svc.org)
    return {"legal_hold_id": hold["legal_hold_id"]}


@app.delete("/customers/{customer_id}/legal-holds/{legal_hold_id}")
def release_hold(customer_id: uuid.UUID, legal_hold_id: uuid.UUID, svc: Svc, actor: Caller) -> dict:
    with connect() as db, db.cursor() as cur:
        existing(cur, svc, customer_id)
    # An unknown or already released hold answers not_found (404).
    released = svc.erasure.release_legal_hold(str(customer_id), str(legal_hold_id), actor, org_id=svc.org)
    return {"holds_released": released["holds_released"]}


@app.post("/customers/{customer_id}/erasure", status_code=202)
def request_erasure(customer_id: uuid.UUID, body: ErasureRequest, svc: Svc, actor: Caller) -> dict:
    with connect() as db, db.cursor() as cur:
        cid = existing(cur, svc, customer_id)[0]
        # Marked first, in its own transaction: the daily job's sweep finds the row by this mark
        # if anything below fails (the library reports each erased label only once).
        cur.execute("UPDATE customer_records.customers SET erased_at = coalesce(erased_at, now()) "
                    "WHERE customer_id = %s", (cid,))
        db.commit()
        decision = svc.erasure.request_erasure_all_labels(cid, body.request_ref, svc.erasure.today(),
                                                          with_ref(actor, body.request_ref), org_id=svc.org)
        clear_erased(cur, cid, decision["erased"])
    return {"request_id": decision["request_id"], "erased": decision["erased"],
            "deferred": [{"key_label": d["key_label"], "until": d["until"], "legal_hold": d["legal_hold"]}
                         for d in decision["deferred"]]}
