"""Finishes work that must not be interrupted, such as writing the audit log."""

import asyncio
from collections.abc import Coroutine
from typing import Any

import anyio


async def finish[T](work: Coroutine[Any, Any, T]) -> T:
    """Run `work` to its end, even if the caller is cancelled meanwhile.

    The cancellation is kept and takes effect at the caller's next await. An anyio shield
    alone does not stop `asyncio.Task.cancel()`, so the work runs in a task of its own.
    """
    task = asyncio.ensure_future(work)
    cancelled = 0
    with anyio.CancelScope(shield=True):
        while not task.done():
            try:
                await asyncio.wait([task])
            except asyncio.CancelledError:
                cancelled += 1
    caller = asyncio.current_task()
    if caller is not None:
        for _ in range(cancelled):
            caller.uncancel()
        for _ in range(cancelled):
            caller.cancel()
    return task.result()
