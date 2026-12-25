# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""U-Boot with flashit, as on devices from Open Mesh, Plasma Cloud and Datto."""

import functools
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import usign
from uboot import (
    ERASE_SIZE,
    FIRMWARE_OFFSET,
    UBoot,
    build_uboot,
    flash_image,
    payload,
)

KEYS_OFFSET = 0x40000
KEY_BLOCK_HDR_SIZE = 8
MTDPARTS = "nor1:256k(u-boot-env),256k(keys),-(firmware)"

MODEL = "PAX1800"
MODEL_THA = b"PAX180"  # in the ARP requests

ENV = {
    "bootdelay": "0",
    "ipaddr": "192.168.100.9",
    "serverip": "192.168.100.8",
    "netmask": "255.255.255.0",
    "tftptimeout": "1000",
    # ap51-flash sends no TFTP error for a missing file
    "tftptimeoutcountmax": "2",
    "arp_target_mac_addr": MODEL_THA.hex(":"),
    "mtdids": "nor1=nor1",
    "mtdparts": MTDPARTS,
    "bootcmd": "if flashit ${loadaddr} fwupgrade.cfg; then "
    "datachk kernel,rootfs; fi; poweroff",
}
DEVICE_MAC = "02:00:00:00:51:01"

GOOD_SIGNATURE = "flashit: fwupgrade.cfg: valid signature"
BAD_SIGNATURE = "flashit: fwupgrade.cfg: invalid signature"
NO_SIGNATURE = "flashit: failed to load fwupgrade.cfg.sig"

KEY_SIZES = {"a": 2048, "b": 4096, "c": 2048}


def build_boot_loader(options):
    return build_uboot(options, "flashit")


@functools.cache
def private_key(name):
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZES[name])


def key_block(names):
    return usign.key_block(private_key(k).public_key() for k in names)


class Firmware:
    """CE01 image with a kernel and a rootfs."""

    def __init__(self, signers=()):
        self.kernel = payload(200 * 1024 + 123, "kernel")
        self.rootfs = payload(400 * 1024 + 45, "rootfs")
        self.kernel_addr = 0
        self.rootfs_addr = -(-len(self.kernel) // ERASE_SIZE) * ERASE_SIZE
        self.cfg = (
            "[kernel]\n"
            "filename=kernel\n"
            f"filemd5sum={hashlib.md5(self.kernel).hexdigest()}\n"
            f"flashaddr=0x{self.kernel_addr:x}\n"
            "checksize=0x0\n"
            "\n"
            "[rootfs]\n"
            "filename=rootfs\n"
            f"filesha256sum={hashlib.sha256(self.rootfs).hexdigest()}\n"
            f"flashaddr=0x{self.rootfs_addr:x}\n"
            "checksize=0x0\n"
        ).encode()
        self.cfg_name = f"fwupgrade.cfg-{MODEL}"
        self.image = usign.Ce01Image(
            MODEL.encode(),
            [
                (self.cfg_name, self.cfg),
                ("kernel", self.kernel),
                ("rootfs", self.rootfs),
            ],
        )
        if signers:
            self.image.sign([private_key(k) for k in signers])

    def tamper(self):
        files = dict(self.image.files)
        files[self.cfg_name] += b"\n"
        self.image.files = list(files.items())


def run_flashit(bench, fw, keys):
    """Returns the content of the firmware partition"""
    flash = flash_image(bench.boot_loader, ENV, [(KEYS_OFFSET, keys)])
    uboot = UBoot(bench, flash)
    uboot.start(fw.image.build(), DEVICE_MAC)
    bench.wait_ap51(rf"device type '{MODEL}' detected")
    bench.wait_poweroff()
    return uboot.flash()[FIRMWARE_OFFSET:]


def check_accepted(bench, fw, firmware):
    console = bench.console()
    assert "flashit: done" in console
    assert "datachk: kernel: OK" in console
    assert "datachk: rootfs: OK" in console
    bench.wait_ap51("image successfully transmitted")
    for addr, data in ((fw.kernel_addr, fw.kernel), (fw.rootfs_addr, fw.rootfs)):
        # no assert on the data, pytest would print the difference
        if firmware[addr : addr + len(data)] != data:
            pytest.fail(f"wrong flash content at {addr:#x}")


def check_rejected(bench, firmware, error):
    console = bench.console()
    assert "flashit: done" not in console
    assert error in console
    assert firmware.count(0xFF) == len(firmware), "firmware partition was written"


@pytest.mark.parametrize("signers", [(), ("a",)], ids=["unsigned", "signed"])
def test_no_key(bench, signers):
    fw = Firmware(signers)
    firmware = run_flashit(bench, fw, b"")
    assert GOOD_SIGNATURE not in bench.console()
    check_accepted(bench, fw, firmware)


@pytest.mark.parametrize(
    ("installed", "signers"),
    [
        pytest.param("a", "a", id="rsa2048"),
        pytest.param("b", "b", id="rsa4096"),
        # the second signature matches the second key
        pytest.param("ab", "cb", id="multiple-keys"),
    ],
)
def test_signed(bench, installed, signers):
    fw = Firmware(signers)
    firmware = run_flashit(bench, fw, key_block(installed))
    assert GOOD_SIGNATURE in bench.console()
    check_accepted(bench, fw, firmware)


def test_unreadable_keys(bench):
    """Without a readable key block, unsigned images are accepted."""
    fw = Firmware()
    keys = bytes(KEY_BLOCK_HDR_SIZE) + key_block("a")[KEY_BLOCK_HDR_SIZE:]
    firmware = run_flashit(bench, fw, keys)
    assert GOOD_SIGNATURE not in bench.console()
    check_accepted(bench, fw, firmware)


def test_missing_signature(bench):
    firmware = run_flashit(bench, Firmware(), key_block("a"))
    check_rejected(bench, firmware, NO_SIGNATURE)


def test_wrong_key(bench):
    firmware = run_flashit(bench, Firmware("c"), key_block("a"))
    check_rejected(bench, firmware, BAD_SIGNATURE)


def test_tampered(bench):
    """fwupgrade.cfg was changed after signing."""
    fw = Firmware("a")
    fw.tamper()
    firmware = run_flashit(bench, fw, key_block("a"))
    check_rejected(bench, firmware, BAD_SIGNATURE)
