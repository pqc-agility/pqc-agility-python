"""Calls a running server: REQUESTS requests, CONCURRENCY at a time, on each path given; every
answer must be valid (and the field opened when a database is used), and the answers must come
from at least MIN_PROCESSES processes. With --inherited, the handle opened before the fork must be
refused with ``forked`` in every worker.

    python check.py http://127.0.0.1:18120 /sign /sign-async
"""

import asyncio
import os
import sys

import httpx

REQUESTS = int(os.environ.get("REQUESTS", "400"))
CONCURRENCY = int(os.environ.get("CONCURRENCY", "16"))
MIN_PROCESSES = int(os.environ.get("MIN_PROCESSES", "1"))


async def main(base: str, paths: list[str]) -> None:
    field = "opened" if os.environ.get("PQCA_DB_HOST") else "none"
    pids, failures = set(), []
    limit = asyncio.Semaphore(CONCURRENCY)
    async with httpx.AsyncClient(base_url=base, timeout=60) as client:
        async def one(i: int) -> None:
            path = paths[i % len(paths)]
            async with limit:
                r = await client.get(path, params={"message": f"message {i}"})
            text = r.text
            if r.status_code != 200 or not text.startswith(f"valid=true field={field} "):
                failures.append(f"{path}: {r.status_code} {text[:200]}")
            else:
                pids.add(text.rsplit("pid=", 1)[1])

        await asyncio.gather(*(one(i) for i in range(REQUESTS)))
        inherited = set()
        if "--inherited" in sys.argv:
            for _ in range(4 * MIN_PROCESSES):
                inherited.add((await client.get("/inherited")).text.split()[0])
    print(f"{base}: {REQUESTS - len(failures)} of {REQUESTS} answers valid, from {len(pids)} processes"
          + (f"; handle opened before the fork: {sorted(inherited)}" if inherited else ""))
    if failures:
        print("\n".join(failures[:10]))
    if failures or len(pids) < MIN_PROCESSES or (inherited and inherited != {"inherited=forked"}):
        sys.exit(1)


asyncio.run(main(sys.argv[1], [a for a in sys.argv[2:] if a.startswith("/")]))
