"""FastAPI under Uvicorn: a synchronous endpoint (FastAPI runs it in its thread pool) and an
asynchronous one that moves the library call off the event loop with ``asyncio.to_thread``."""

import asyncio

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

import common

app = FastAPI()


@app.get("/sign", response_class=PlainTextResponse)
def sign(message: str = "hello") -> str:
    return common.work(message)


@app.get("/sign-async", response_class=PlainTextResponse)
async def sign_async(message: str = "hello") -> str:
    return await asyncio.to_thread(common.work, message)


@app.get("/inherited", response_class=PlainTextResponse)
def inherited() -> str:
    return common.inherited()
