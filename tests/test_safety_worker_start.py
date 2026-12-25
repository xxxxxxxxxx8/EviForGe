"""The worker says in one sentence why it cannot work, and it leaves without a word after Ctrl+C."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize(("address", "words"), [
    ("", "This worker gets its jobs from Redis. Set EVIFORGE_REDIS_URL"),
    ("redis://127.0.0.1:1/0", "The worker cannot reach Redis"),
    ("somewhere", "The worker cannot reach Redis"),
])
def test_a_worker_without_redis_says_what_is_missing(tmp_path: Path, address: str, words: str) -> None:
    env = {**os.environ, "EVIFORGE_DATA_DIR": str(tmp_path), "EVIFORGE_REDIS_URL": address}
    worker = subprocess.run([sys.executable, "-m", "eviforge.worker"], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert worker.returncode == 1 and worker.stderr.startswith(words) and worker.stderr.count("\n") == 1


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such signals")
def test_ctrl_c_ends_it_without_a_word(tmp_path: Path) -> None:
    script = "import runpy, sys, time; import eviforge.core.db as db; sys.argv = ['worker', '--waiting']; " \
             "db.create_session_factory = lambda url: (print('busy', flush=True), time.sleep(60)); runpy.run_module('eviforge.worker', run_name='__main__')"
    worker = subprocess.Popen([sys.executable, "-c", script], cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert worker.stdout.readline() == "busy\n"
    worker.send_signal(signal.SIGINT)
    assert worker.communicate(timeout=60)[1] == ""
    assert worker.returncode == -signal.SIGINT
