# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""TFTP server mode: ap51-flash pushes the image to a Ubiquiti device."""

import time

import pytest

from emu.bootloaders import UbntTftpServerDevice
from harness import images

DEV_MAC = "02:00:00:00:10:01"


def expected(img):
    return images.pad(img, images.round_up(len(img)))


@pytest.mark.parametrize("magic", [b"UBNT", b"OPEN"])
def test_ubnt(env, magic):
    img = images.ubnt_image(100000, magic=magic)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC)
    dev.finish(60)

    assert dev.filename == '"flash_update"'
    assert dev.mode == "octet"
    assert dev.client[2] == 13337
    # 20 replies are ignored before the device is accepted
    assert dev.arp_requests >= 21
    assert dev.data == expected(img)

    ap51.wait_for(r"device type 'ubiquiti' detected")
    ap51.wait_for(
        r"connection to tftp server established - uploading "
        rf"{len(expected(img)) // 512} blocks"
    )
    ap51.wait_for(r"image successfully transmitted")
    ap51.wait_for(rf"\[{DEV_MAC}\]: ubiquiti: flash complete")


@pytest.mark.parametrize(
    "size", [64 * 1024, 64 * 1024 + 1, 128 * 1024 - 1], ids=lambda s: f"{s}B"
)
def test_ubnt_padding(env, size):
    """The image is padded with zeros to a multiple of 64 KiB."""
    img = images.ubnt_image(size)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC)
    dev.finish(60)
    assert dev.data == expected(img)
    ap51.wait_for(r"ubiquiti: flash complete")


def test_ubnt_lost_acks(env):
    """ap51-flash has no own timer here; the device repeats its ACK."""
    img = images.ubnt_image(70000)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC, lose_acks=(1, 2, 77, 256))
    dev.finish(60)
    assert dev.data == expected(img)
    ap51.wait_for(r"ubiquiti: flash complete")


def test_ubnt_early_arp(env):
    """An ARP right after the upload comes from the boot loader, not from
    the new firmware. Only an ARP after 10 s of silence counts."""
    img = images.ubnt_image(70000)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC, early_arp=1)

    deadline = time.monotonic() + 30
    while not any("early ARP" in line for line in dev.log_lines):
        assert time.monotonic() < deadline, "no early ARP"
        assert not dev.done.is_set(), dev.log_lines
        time.sleep(0.05)
    time.sleep(0.5)
    assert "flash complete" not in ap51.output()

    dev.finish(60)
    assert dev.data == expected(img)
    ap51.wait_for(r"ubiquiti: flash complete")


def test_ubnt_rejected_image(env):
    """A boot loader that rejected the image keeps sending ARPs. Each one
    restarts the 10 s of silence."""
    img = images.ubnt_image(70000)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC, reject_image=True)
    dev.finish(60)

    ap51.wait_for(r"image successfully transmitted")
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


def test_ubnt_read_request(env):
    """A read request doesn't restart the upload."""
    img = images.ubnt_image(70000)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC, rrq_after=10)
    dev.finish(60)
    assert dev.data == expected(img)
    ap51.wait_for(r"ubiquiti: flash complete")


def test_ubnt_lost_first_block(env):
    """The device repeats its ACK 0. This doesn't open the image again."""
    img = images.ubnt_image(70000)
    path = env.image(img)
    ap51 = env.start(path)
    dev = env.device(UbntTftpServerDevice, DEV_MAC, lose_blocks=(1,))
    dev.finish(60)
    assert dev.data == expected(img)
    ap51.wait_for(r"ubiquiti: flash complete")
    assert ap51.count_open(path) == 0


def test_ubnt_block_number_wrap(env):
    """The 16 bit block number wraps after 65535 blocks.

    The ACK before the second lost block has the number 0 again.
    """
    img = images.ubnt_image(65536 * 512 + 1000)
    ap51 = env.start(env.image(img))
    dev = env.device(UbntTftpServerDevice, DEV_MAC, lose_blocks=(65536, 65537))
    dev.finish(300)
    # don't let pytest explain a difference of 32 MiB
    same = dev.data == expected(img)
    assert same
    ap51.wait_for(r"ubiquiti: flash complete")
