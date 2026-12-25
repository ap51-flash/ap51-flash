# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""U-Boot which downloads a single file, as on the Zyxel NBG6817 and the MR500."""

import dataclasses
import time
import zlib
from collections.abc import Callable

import pytest

from harness import images
from uboot import (
    BOOT_OK,
    FIRMWARE_ADDR,
    UBoot,
    broken_firmware,
    build_uboot,
    flash_image,
)

DEVICE_MAC = "02:00:00:00:51:05"
TFTP_BLOCK = 512
SIZE = 600 * 1024 + 123


def zyxel_image(size):
    kernel = images.payload(200 * 1024 + 11, "kernel")
    rootfs = images.payload(size - images.HDR_SIZE - len(kernel), "rootfs")
    return images.zyxel_image(kernel, rootfs, model=b"NBG6817")


@dataclasses.dataclass
class Model:
    desc: str  # in the output of ap51-flash
    server_ip: str  # hardcoded in ap51-flash
    device_ip: str
    filename: str
    image: Callable[[int], bytes]
    flash_time: int  # base of the estimate in ap51-flash, in seconds


ZYXEL = Model("Zyxel", "192.168.1.99", "192.168.1.98", "ras.bin", zyxel_image, 10)
MR500 = Model(
    "MR500 router",
    "192.168.99.8",
    "192.168.99.9",
    "mr500.bin",
    images.uboot_image,
    45,
)


def build_boot_loader(options):
    return build_uboot(options, "tftp_client")


def env(model, firmware, reboot_arp=True):
    boot = f"echo {BOOT_OK}; "
    # an ARP packet is enough, ap51-flash doesn't answer it
    boot += "ping $serverip" if reboot_arp else "poweroff"
    return {
        "bootdelay": "0",
        "ipaddr": model.device_ip,
        "serverip": model.server_ip,
        "netmask": "255.255.255.0",
        "autoload": "no",
        "bootfile": model.filename,
        "fw_addr": FIRMWARE_ADDR,
        "fw_size": f"{len(firmware):x}",
        "fw_crc": f"{zlib.crc32(firmware):08x}",
        "recovery": "if tftp $loadaddr $bootfile; then "
        "erase $fw_addr +$filesize && cp.b $loadaddr $fw_addr $filesize && reset; "
        "fi",
        "bootcmd": f"if crc32 -v $fw_addr $fw_size $fw_crc; then {boot}; "
        "else run recovery; fi",
    }


def flash_device(bench, model, size, content=(), reboot_arp=True):
    """Returns the seconds between the upload and "flash complete"."""
    firmware = model.image(size)
    flash = flash_image(bench.boot_loader, env(model, firmware, reboot_arp), content)
    uboot = UBoot(bench, flash)
    uboot.start(firmware, DEVICE_MAC)

    bench.wait_ap51(f"device type '{model.desc}' detected")
    bench.wait_ap51(f"tftp client asks for '{model.filename}'")
    bench.wait_ap51("image successfully transmitted")
    sent = time.monotonic()
    bench.wait_ap51(f"{model.desc}: flash complete")
    elapsed = time.monotonic() - sent
    uboot.check_flashed(flash, firmware)
    return elapsed


def flash_estimate(model, size):
    return model.flash_time + size // 65536


@pytest.mark.parametrize(
    ("model", "size", "content"),
    [
        pytest.param(ZYXEL, SIZE, [], id="zyxel"),
        pytest.param(ZYXEL, SIZE, [broken_firmware()], id="zyxel-upgrade"),
        pytest.param(ZYXEL, 1000 * TFTP_BLOCK, [], id="zyxel-full-block"),
        pytest.param(ZYXEL, 30 * 1024 * 1024 + 1, [], id="zyxel-large"),
        pytest.param(MR500, SIZE, [], id="mr500"),
        pytest.param(MR500, SIZE, [broken_firmware()], id="mr500-upgrade"),
    ],
)
def test_reboot_arp(bench, model, size, content):
    """An ARP packet after the reset ends the flashing."""
    elapsed = flash_device(bench, model, size, content)
    assert elapsed < flash_estimate(model, size) - 1, "the ARP packet was ignored"


@pytest.mark.parametrize("model", [ZYXEL, MR500], ids=["zyxel", "mr500"])
def test_timer(bench, model):
    """Without an ARP packet, ap51-flash estimates the end of the flashing."""
    elapsed = flash_device(bench, model, SIZE, reboot_arp=False)
    # ap51-flash only knows full seconds and its output is seen late
    assert elapsed >= flash_estimate(model, SIZE) - 2


@pytest.mark.parametrize(
    ("model", "other"),
    [pytest.param(ZYXEL, MR500, id="zyxel"), pytest.param(MR500, ZYXEL, id="mr500")],
)
def test_no_image(bench, model, other):
    """ap51-flash only has an image for another device."""
    flash = flash_image(bench.boot_loader, env(model, model.image(SIZE)))
    uboot = UBoot(bench, flash)
    uboot.start(other.image(SIZE), DEVICE_MAC)

    bench.wait_no_image(model.desc)
    uboot.check_untouched(flash)
