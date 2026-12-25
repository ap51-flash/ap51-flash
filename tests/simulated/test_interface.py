# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Handling of the network interface."""

import subprocess

from harness.netns import ip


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
