# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Helpers to build the boot loaders."""

import hashlib
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


class BuildError(Exception):
    pass


def log(msg):
    print(msg, flush=True)


def run(cmd, **kw):
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def fingerprint(*items):
    """Hash of strings and the content of files"""
    digest = hashlib.sha256()
    for item in items:
        data = item.read_bytes() if isinstance(item, Path) else item.encode()
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def cached_build(dest, key, build):
    """Directory with the files returned by build(), only called for a new key"""
    stamp = dest / "key"
    if stamp.exists() and stamp.read_text() == key:
        return dest

    files = build()
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    for path in files:
        shutil.copy(path, dest)
    stamp.write_text(key)
    return dest
