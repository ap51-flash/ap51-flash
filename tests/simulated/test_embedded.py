# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""ap51-flash with images compiled into the binary."""

import pytest

from emu.bootloaders import (
    NetconsoleDevice,
    RedBootDevice,
    TftpClientDevice,
    UbntTftpServerDevice,
)
from harness import ap51 as ap51mod
from harness import images


def test_version(embedded):
    res = ap51mod.run(embedded.binary, ["-v"])
    assert res.returncode == 0
    assert "[embedded: test-images]" in res.stdout


def test_ce(env, embedded):
    ap51 = env.start(binary=embedded.binary)
    dev = env.device(
        TftpClientDevice,
        "02:00:00:00:40:01",
        "192.168.100.9",
        "192.168.100.8",
        b"\0" * 6,
        cfg_name="fwupgrade.cfg",
    )
    dev.finish(30)
    assert dev.flash == {"kernel": embedded.ce.kernel, "rootfs": embedded.ce.rootfs}
    ap51.wait_for(r"serving kernel portion of: embedded image")
    ap51.wait_for(r"OM2P: flash complete")


def test_uboot(env, embedded):
    ap51 = env.start(binary=embedded.binary)
    dev = env.device(
        TftpClientDevice,
        "02:00:00:00:40:02",
        "192.168.99.9",
        "192.168.99.8",
        b"\0" * 6,
        filename="mr500.bin",
    )
    dev.finish(30)
    assert dev.flash == {"mr500.bin": embedded.uboot}
    ap51.wait_for(r"MR500 router: flash complete")


def test_zyxel(env, embedded):
    ap51 = env.start(binary=embedded.binary)
    dev = env.device(
        TftpClientDevice,
        "02:00:00:00:40:03",
        "192.168.1.98",
        "192.168.1.99",
        b"\0" * 6,
        filename="ras.bin",
    )
    dev.finish(30)
    assert dev.flash == {"ras.bin": embedded.zyxel}
    ap51.wait_for(r"Zyxel: flash complete")


def test_netconsole(env, embedded):
    ap51 = env.start(binary=embedded.binary)
    dev = env.device(NetconsoleDevice)
    dev.finish(30)
    assert dev.data == embedded.uboot
    ap51.wait_for(r"AP121F: flash complete")


def test_ubnt(env, embedded):
    ap51 = env.start(binary=embedded.binary)
    dev = env.device(UbntTftpServerDevice, "02:00:00:00:40:04")
    dev.finish(40)
    assert dev.data == images.pad(embedded.ubnt, images.round_up(len(embedded.ubnt)))
    ap51.wait_for(r"ubiquiti: flash complete")


def test_redboot(env, embedded):
    ap51 = env.start(binary=embedded.binary)
    dev = env.device(RedBootDevice, "02:00:00:00:40:05")
    dev.finish(40)
    assert dev.loaded["kernel"] == images.pad(
        embedded.kernel, images.round_up(len(embedded.kernel))
    )
    assert dev.loaded["rootfs"] == images.pad(
        embedded.rootfs, images.round_up(len(embedded.rootfs))
    )
    ap51.wait_for(r"redboot: flash complete")


def test_image_argument_disables_embedded(env, embedded):
    """An image on the command line replaces all embedded images."""
    fw = images.CeFirmware(["OM2P"], seed="cmdline")
    ap51 = env.start(env.image(fw.data), binary=embedded.binary)
    dev = env.device(
        TftpClientDevice,
        "02:00:00:00:40:06",
        "192.168.99.9",
        "192.168.99.8",
        b"\0" * 6,
        filename="mr500.bin",
        arp_timeout=3,
    )
    with pytest.raises(Exception, match="no ARP reply"):
        dev.finish(30)
    ap51.wait_for(r"Embedded image disabled")
    ap51.wait_for(r"'MR500 router' that we have no image for")

    dev = env.device(
        TftpClientDevice,
        "02:00:00:00:40:07",
        "192.168.100.9",
        "192.168.100.8",
        b"\0" * 6,
        cfg_name="fwupgrade.cfg",
    )
    dev.finish(30)
    assert dev.flash == {"kernel": fw.kernel, "rootfs": fw.rootfs}
