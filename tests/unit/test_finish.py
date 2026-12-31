"""Work that must reach its end even when the caller is cancelled."""

import asyncio

import anyio
import pytest

from bufferstop.finish import finish


@pytest.mark.parametrize("kind", ["asyncio", "anyio", "twice"])
def test_work_ends_and_the_cancellation_comes_after_it(kind: str) -> None:
    seen: list[str] = []

    async def work() -> str:
        await asyncio.sleep(0.05)
        seen.append("worked")
        return "result"

    async def caller() -> None:
        try:
            seen.append(await finish(work()))
            await asyncio.sleep(1)
            seen.append("not cancelled")
        except asyncio.CancelledError:
            seen.append("cancelled")
            raise

    async def go() -> None:
        if kind == "anyio":
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(caller)
                await asyncio.sleep(0.01)
                tasks.cancel_scope.cancel()
            return
        task = asyncio.create_task(caller())
        for _ in range(2 if kind == "twice" else 1):
            await asyncio.sleep(0.01)
            task.cancel()
        await asyncio.wait([task])
        assert task.cancelled()

    asyncio.run(go())
    assert seen == ["worked", "result", "cancelled"]


def test_time_limit_around_the_work_still_applies_afterwards() -> None:
    async def go() -> None:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.01):
                assert await finish(asyncio.sleep(0.05, "done")) == "done"
                await asyncio.sleep(1)
        await asyncio.sleep(0)  # Nothing is left over to cancel later work.

    asyncio.run(go())


def test_errors_are_passed_on() -> None:
    async def fail() -> None:
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        asyncio.run(finish(fail()))
