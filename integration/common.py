"""What every framework test application does, the way an application should.

The handles are opened once per process, on first use, and again in a process that a server
forked after they were opened: a handle opened before ``fork()`` is refused in the child with
reason ``forked`` (its database connections belong to the parent). Each request signs and
verifies with Core, and, when a database is configured (``PQCA_DB_HOST``), protects and opens a
field with Engine.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path

from pqc_agility import Core, Engine, PqcaError, version

CONFIG = Path(__file__).resolve().parents[1] / "examples" / "config" / "development.json"
_lock = threading.Lock()
_pid = None
_core: Core | None = None
_engine: Engine | None = None
_keys: tuple | None = None
# Opened when the module is imported: in a server that forks after importing the application
# (Gunicorn --preload), this one belongs to the parent process.
_at_import = Core({"config_version": 1, "profile": "development"}) if os.environ.get("PQCA_IT_OPEN_AT_IMPORT") else None


def handles() -> tuple[Core, Engine | None, tuple]:
    global _pid, _core, _engine, _keys
    with _lock:
        if _pid != os.getpid():
            _core = Core({"config_version": 1, "profile": "development"})
            _engine = Engine(json.loads(CONFIG.read_text())) if os.environ.get("PQCA_DB_HOST") else None
            _keys = _core.generate_key("ML-DSA-65")
            _pid = os.getpid()
        return _core, _engine, _keys


def work(message: str) -> str:
    """Signs and verifies the message; protects and opens it as a field when there is a database."""
    core, engine, (private_key, public_key) = handles()
    data = message.encode()
    valid = core.verify("ML-DSA-65", public_key, data, core.sign("ML-DSA-65", private_key, data))
    field = "none"
    if engine is not None:
        org, row = os.environ["PQCA_IT_ORG"], str(uuid.uuid4())
        stored = engine.protect_field("customers_example", "email", [row], data, org_id=org)
        field = "opened" if engine.open_field("customers_example", "email", [row], stored) == data else "wrong"
    return f"valid={str(valid).lower()} field={field} version={version()} pid={os.getpid()}"


def inherited() -> str:
    """Uses the handle opened at import: in a forked worker it must be refused with ``forked``."""
    if _at_import is None:
        return "inherited=none"
    try:
        _at_import.random_bytes(4)
        return f"inherited=usable pid={os.getpid()}"
    except PqcaError as e:
        return f"inherited={e.reason} pid={os.getpid()}"
