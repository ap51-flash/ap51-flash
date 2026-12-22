# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Netconsole mode: Alfa Network AP121F U-Boot."""

import pytest

from emu.bootloaders import AP121F_MAC, NetconsoleDevice
from harness import images


@pytest.mark.parametrize("filename", ["firmware.bin", "mr500.bin"])
def test_ap121f(env, filename):
    img = images.uboot_image(120000)
    ap51 = env.start(env.image(img))
    dev = env.device(NetconsoleDevice, filename=filename)
    dev.finish(30)

    assert dev.commands == ["run fw_upg; reset\n"]
    assert dev.data == img
    ap51.wait_for(r"device type 'Alfa Network AP121F' detected")
    ap51.wait_for(r"image successfully transmitted")
    ap51.wait_for(
        rf"\[{AP121F_MAC}\]: Alfa Network AP121F: flash complete. "
        r"Rebooting"
    )


def test_ap121f_wrong_mac(env):
    """Only the fixed AP121F MAC address is accepted."""
    img = images.uboot_image(120000)
    ap51 = env.start(env.image(img))
    dev = env.device(NetconsoleDevice, mac="02:00:00:00:30:01", arp_timeout=3)
    with pytest.raises(Exception, match="no ARP reply"):
        dev.finish(30)
    assert "detected" not in ap51.output()


def test_ap121f_arp_after_upload(env):
    """U-Boot can resolve the server again before it prints the result."""
    img = images.uboot_image(120000)
    ap51 = env.start(env.image(img))
    dev = env.device(NetconsoleDevice, arp_after_upload=True)
    dev.finish(30)

    assert dev.data == img
    ap51.wait_for(r"flash complete. Rebooting")
