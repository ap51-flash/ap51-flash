# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Private network namespace and veth links for the tests."""

import ctypes
import os
import subprocess

CLONE_NEWNET = 0x40000000
CLONE_NEWUSER = 0x10000000


def _unshare(flags):
    if hasattr(os, "unshare"):
        os.unshare(flags)
        return

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(flags) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def _write(path, data):
    with open(path, "w") as f:
        f.write(data)


def enter_private_netns():
    """Move the whole test process into a fresh network namespace.

    Root only needs a new network namespace. Everybody else gets a user
    namespace on top, in which it is root and owns the network namespace.
    Must run before any thread is started.
    """
    if os.geteuid() == 0:
        _unshare(CLONE_NEWNET)
    else:
        uid, gid = os.geteuid(), os.getegid()
        _unshare(CLONE_NEWUSER | CLONE_NEWNET)
        _write("/proc/self/setgroups", "deny")
        _write("/proc/self/uid_map", f"0 {uid} 1")
        _write("/proc/self/gid_map", f"0 {gid} 1")

    ip("link", "set", "lo", "up")


def ip(*args):
    subprocess.run(
        ["ip", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )


class VethPair:
    """veth pair: one end for ap51-flash, one end for the emulated devices."""

    _counter = 0

    def __init__(self):
        VethPair._counter += 1
        n = VethPair._counter
        self.host = f"ap51-{n}"
        self.dev = f"dev-{n}"

        ip("link", "add", self.host, "type", "veth", "peer", "name", self.dev)
        for name in (self.host, self.dev):
            # no IPv6 link-local address, no DAD/RS/MLD noise on the link
            ip("link", "set", "dev", name, "addrgenmode", "none")
            ip("link", "set", "dev", name, "up")

    def delete(self):
        try:
            ip("link", "del", self.host)
        except subprocess.CalledProcessError:
            pass
