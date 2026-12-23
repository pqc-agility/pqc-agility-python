"""Loads the PQC Agility C library through cffi (ABI mode: no compiler needed).

The declarations below mirror ``crates/pqc-agility-ffi/include/pqc_agility.h``; a test checks
that they declare the same functions.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from cffi import FFI

CDEF = """
#define PQCA_OK 0
#define PQCA_ERROR 1
#define PQCA_INVALID_ARGUMENT 2

typedef uint64_t pqca_engine;
typedef uint64_t pqca_provisioning;
typedef uint64_t pqca_erasure;
typedef uint64_t pqca_core;

const char *pqca_version(void);
int pqca_abi_major(void);

int pqca_engine_open(const char *config_json, pqca_engine *out, char **error_json);
void pqca_engine_close(pqca_engine engine);
int pqca_engine_call(pqca_engine engine, const char *operation, const char *request_json,
                     char **response_json, char **error_json);

int pqca_provisioning_open(const char *config_json, pqca_provisioning *out, char **error_json);
void pqca_provisioning_close(pqca_provisioning handle);
int pqca_provisioning_call(pqca_provisioning handle, const char *operation,
                           const char *request_json, char **response_json, char **error_json);

int pqca_erasure_open(const char *config_json, pqca_erasure *out, char **error_json);
void pqca_erasure_close(pqca_erasure handle);
int pqca_erasure_call(pqca_erasure handle, const char *operation, const char *request_json,
                      char **response_json, char **error_json);

int pqca_core_open(const char *config_json, pqca_core *out, char **error_json);
void pqca_core_close(pqca_core core);
int pqca_core_call(pqca_core core, const char *operation, const char *request_json,
                   char **response_json, char **error_json);

void pqca_string_free(char *s);
"""

# The C ABI major version this package is written for (PQCA_ABI_MAJOR in the header).
ABI_MAJOR = 2

ffi = FFI()
ffi.cdef(CDEF)


def _library_name() -> str:
    if sys.platform == "win32":
        return "pqc_agility.dll"
    if sys.platform == "darwin":
        return "libpqc_agility.dylib"
    return "libpqc_agility.so"


def _locate() -> str:
    """The library path: ``PQCA_LIBRARY`` if set, else next to this package."""
    explicit = os.environ.get("PQCA_LIBRARY")
    if explicit:
        return explicit
    bundled = Path(__file__).with_name(_library_name())
    if bundled.exists():
        return str(bundled)
    raise OSError(
        f"PQC Agility library not found: set PQCA_LIBRARY or place {_library_name()} "
        "next to the pqc_agility package"
    )


def _load():
    """Opens the library and refuses one built for another ABI major version."""
    path = _locate()
    loaded = ffi.dlopen(path)
    try:
        major = loaded.pqca_abi_major()
    except AttributeError:
        major = 1  # 0.1.0-beta.4 and older report no ABI version
    if major != ABI_MAJOR:
        raise OSError(
            f"the PQC Agility library at {path} has C ABI {major}; this package needs C ABI "
            f"{ABI_MAJOR}: install the library released with this package"
        )
    return loaded


lib = _load()
