# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Control of the ap51-flash process under test."""

import os
import pty
import re
import signal
import subprocess
import threading
import time
import tty
from pathlib import Path

SANITIZER_PATTERNS = (
    "ERROR: AddressSanitizer",
    "ERROR: LeakSanitizer",
    "runtime error:",
)


class Ap51Error(Exception):
    pass


def sanitizer_errors(output):
    return [p for p in SANITIZER_PATTERNS if p in output]


class Ap51Flash:
    def __init__(self, binary, args, log_path):
        self.args = [str(binary), *map(str, args)]
        self.log_path = log_path
        log_path.write_bytes(b"")

        # a terminal keeps stdout line buffered, so the printf() messages
        # show up in order with the stderr ones
        master, slave = pty.openpty()
        tty.setraw(slave)
        self.proc = subprocess.Popen(
            self.args,
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        )
        os.close(slave)
        self._reader = threading.Thread(target=self._read, args=(master,), daemon=True)
        self._reader.start()
        self.returncode = None

    def _read(self, fd):
        with open(self.log_path, "ab", buffering=0) as log:
            while True:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                log.write(data)
        os.close(fd)

    def _finish(self):
        self._reader.join(5)

    def output(self):
        with open(self.log_path, "rb") as f:
            return f.read().decode(errors="replace")

    def wait_for(self, pattern, timeout=10, count=1):
        """Wait until regex pattern appeared count times in the output."""
        deadline = time.monotonic() + timeout
        regex = re.compile(pattern)
        while True:
            out = self.output()
            matches = regex.findall(out)
            if len(matches) >= count:
                return matches
            if self.proc.poll() is not None:
                raise Ap51Error(
                    f"ap51-flash exited ({self.proc.returncode}) "
                    f"while waiting for {pattern!r}:\n{out}"
                )
            if time.monotonic() > deadline:
                raise Ap51Error(f"timeout waiting for {pattern!r}:\n{out}")
            time.sleep(0.05)

    def stop(self, timeout=10):
        """Terminate like a user pressing Ctrl-C, return the exit code."""
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise Ap51Error("ap51-flash did not exit on SIGINT")
        self.returncode = self.proc.returncode
        self._finish()
        return self.returncode

    def count_open(self, path):
        """Number of file descriptors of ap51-flash that refer to path."""
        fds = Path(f"/proc/{self.proc.pid}/fd")
        return sum(os.readlink(fd) == str(path) for fd in fds.iterdir())

    def sanitizer_errors(self):
        return sanitizer_errors(self.output())


def run(binary, args, timeout=10):
    """Run ap51-flash to completion (for command line checks)."""
    res = subprocess.run(
        [str(binary), *map(str, args)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    # a sanitizer error also gives the exit code != 0 that many tests expect
    if sanitizer_errors(res.stderr):
        raise Ap51Error(f"sanitizer error:\n{res.stderr}")
    return res
