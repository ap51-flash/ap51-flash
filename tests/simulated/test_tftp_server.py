# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""TFTP server mode: ap51-flash pushes the image to a Ubiquiti device."""

import time

import pytest

from emu.bootloaders import UbntTftpServerDevice
from harness import images

DEV_MAC = "02:00:00:00:10:01"


def test_ubnt_rejected_image(env):
    """A boot loader that rejected the image keeps sending ARPs. Each one
    restarts the 10 s of silence."""
    img = images.ubnt_image(70000)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC, reject_image=True)
    dev.finish(60)

    time.sleep(0.5)
    assert "flash complete" not in ap51.output()


def test_ubnt_no_image(env):
    """A Ubiquiti device is found, but only a CE image was given."""
    fw = images.CeFirmware(["OM2P"])
    ap51 = env.start(env.image(fw.data))
    dev = env.device(UbntTftpServerDevice, DEV_MAC)
    ap51.wait_for(r"is of type 'ubiquiti' that we have no image for", timeout=20)
    dev.stop()
    with pytest.raises(Exception, match="stopped"):
        dev.finish(5)
    assert dev.filename is None
