"""Several hands: every piece of work gets a process of its own, so a file that crashes a module or eats all memory takes nothing else with it."""
from __future__ import annotations

import ctypes
import json
import os
import signal
import sys
from collections.abc import Callable, Iterator
from typing import Any

from eviforge.worker import _limit_memory

MOST = 6
ROOM_FOR_ONE = 768 << 20
DIE_WITH_PARENT = 1


def hands() -> int:
    """How many processes this computer can bear at once."""
    try:
        with open("/proc/meminfo", encoding="ascii") as file:
            free = next(int(line.split()[1]) << 10 for line in file if line.startswith("MemAvailable"))
        return max(1, min(MOST, len(os.sched_getaffinity(0)), free // ROOM_FOR_ONE))
    except (OSError, StopIteration, ValueError, AttributeError):
        return 1


def _child(task: Callable[[], Any], pipe) -> None:
    # Ctrl+C reaches every process in the terminal. Only the parent decides what happens then.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.SIG_DFL)
    ctypes.CDLL(None).prctl(DIE_WITH_PARENT, signal.SIGKILL)
    _limit_memory()
    pipe.send_bytes(json.dumps(_answer(task), default=str).encode())


def _answer(task: Callable[[], Any]) -> tuple[Any, str | None]:
    try:
        return task(), None
    except MemoryError:
        return None, "This file needs more memory than the limit allows. EVIFORGE_JOB_MAX_MB raises it."
    except Exception as error:
        return None, str(error) or type(error).__name__


def why(code: int | None) -> str:
    if code is None:
        # That is all the worker of Redis says about a process that it ended itself.
        return "This did not stop when its time was up, so its process was ended. EVIFORGE_JOB_TIMEOUT_SECONDS sets the limit."
    how = signal.Signals(-code).name if code and code < 0 else f"code {code}"
    if how in {"SIGINT", "SIGTERM"}:
        return "Somebody stopped this. Start it again."
    if how == "SIGKILL":
        return "The computer stopped this, probably because it ran out of memory."
    return f"This file made the module crash ({how})."


def work(tasks: list[Callable[[], Any]], before: Callable[[], None] = lambda: None) -> Iterator[tuple[int, Any, str | None]]:
    """Yield (number of the task, its result as JSON knows it, what went wrong) as soon as each one is done. before runs ahead of every split."""
    if sys.platform != "linux":
        for number, task in enumerate(tasks):
            yield number, *_answer(task)
        return
    from multiprocessing import connection, get_context

    context, most = get_context("fork"), hands()
    waiting, busy = list(enumerate(tasks))[::-1], {}
    try:
        while waiting or busy:
            while waiting and len(busy) < most:
                number, task = waiting.pop()
                before()
                ours, theirs = context.Pipe(duplex=False)
                child = context.Process(target=_child, args=(task, theirs), daemon=True)
                child.start()
                theirs.close()
                busy[ours] = number, child
            for pipe in connection.wait(list(busy)):
                try:
                    answer = json.loads(pipe.recv_bytes())
                except EOFError:
                    answer = None
                number, child = busy.pop(pipe)
                pipe.close()
                child.join()
                yield number, *(answer or (None, why(child.exitcode)))
    finally:
        for _, child in busy.values():
            child.kill()
            child.join()
