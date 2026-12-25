# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Handling of the network interface."""

import socket
import subprocess

from harness import images
from harness.ap51 import run
from harness.netns import VethPair, ip


def test_list_strips_control_characters(ap51_binary):
    """Interface names cannot inject terminal escape sequences."""
    name = "a\x1b[31m\x7f\u009bb"
    ip("link", "add", name, "type", "veth", "peer", "name", "ctrl-peer")
    try:
        # bytes, so the C1 control is compared as it is sent to the terminal
        res = subprocess.run(
            [str(ap51_binary)], capture_output=True, timeout=10, check=False
        )
    finally:
        ip("link", "del", "ctrl-peer")
    assert b": a[31mb\n" in res.stderr


def test_number_out_of_range(ap51_binary, tmp_path):
    """A too large number must not wrap around to an existing interface."""
    path = tmp_path / "ubnt.bin"
    path.write_bytes(images.ubnt_image(70000))
    link = VethPair()
    try:
        # ap51-flash exits right away when it selects this interface
        ip("link", "set", "dev", link.host, "down")
        number = socket.if_nametoindex(link.host) + 2**32
        res = run(ap51_binary, [number, path])
    finally:
        link.delete()
    assert res.returncode != 0
    assert f"interface does not exist: {number}" in res.stderr
