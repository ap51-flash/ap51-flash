# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Handling of the network interface."""

import json
import signal
import socket
import subprocess

import pytest

from harness import images
from harness.ap51 import run
from harness.netns import VethPair, ip


def link_info(name):
    out = subprocess.check_output(["ip", "-d", "-j", "link", "show", "dev", name])
    return json.loads(out)[0]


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


@pytest.mark.parametrize("before", [False, True])
def test_promisc_restored(env, before):
    """Promiscuous mode is only changed while ap51-flash runs."""
    name = env.link.host
    if before:
        ip("link", "set", "dev", name, "promisc", "on")

    env.start(env.image(images.ubnt_image(70000)))
    assert link_info(name)["promiscuity"] > 0

    env.ap51.stop()
    assert (link_info(name)["promiscuity"] > 0) == before


def test_promisc_killed(env):
    """Promiscuous mode doesn't stay enabled without a clean exit."""
    env.expect_exit_code = -signal.SIGKILL
    env.start(env.image(images.ubnt_image(70000)))
    assert link_info(env.link.host)["promiscuity"] > 0

    env.ap51.proc.kill()
    env.ap51.proc.wait(10)
    assert link_info(env.link.host)["promiscuity"] == 0


def test_interface_removed(env):
    """Stop when the interface disappears, e.g. an unplugged USB adapter."""
    env.expect_exit_code = 255
    env.start(env.image(images.ubnt_image(70000)))
    env.link.delete()
    env.ap51.proc.wait(10)
    assert "interface was removed" in env.ap51.output()
