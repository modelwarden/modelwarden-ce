"""Test-only, never shipped: a test puts this folder on PYTHONPATH in a hook's environment, and the
kept T's write then never returns. An os.replace into a hook-budget folder records the process, and
whether it runs on the main thread, in MW_TEST_STALL_MARKER, then sleeps for good, like a stalled
filesystem (review #21141).

With MW_TEST_STALL_STDERR=1 the stalled write first starts a stderr write that never returns, so
its thread holds stderr's buffer lock, as a diagnostic written to a pipe nobody reads would: an
exit that flushes stderr then waits for good (review #21177)."""

import io
import json
import os
import sys
import threading
import time

_MARKER = os.environ.get("MW_TEST_STALL_MARKER")
_HOLD_STDERR = os.environ.get("MW_TEST_STALL_STDERR") == "1"
_REPLACE = os.replace
_holding = threading.Event()


class _StallingStderr(io.RawIOBase):
    """File descriptor 2, except that a write never returns once the stall has begun."""

    def writable(self):
        return True

    def write(self, data):
        if _holding.is_set():
            time.sleep(3600)
        return os.write(2, bytes(data))


if _HOLD_STDERR:
    sys.stderr = io.TextIOWrapper(
        io.BufferedWriter(_StallingStderr()), encoding="utf-8", errors="backslashreplace", line_buffering=True
    )


def _stalled_replace(source, destination, *args, **kwargs):
    if _MARKER and f"{os.sep}hook-budget{os.sep}" in os.fspath(destination):
        with open(_MARKER, "w", encoding="utf-8") as handle:
            json.dump({"pid": os.getpid(), "main_thread": threading.current_thread() is threading.main_thread()}, handle)
        if _HOLD_STDERR:
            _holding.set()
            # Line buffered: this write flushes, and the flush holds the buffer lock for good.
            sys.stderr.write("held\n")
        time.sleep(3600)
    return _REPLACE(source, destination, *args, **kwargs)


os.replace = _stalled_replace
