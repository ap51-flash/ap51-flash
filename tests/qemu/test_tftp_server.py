# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""U-Boot with a TFTP server, as in the recovery mode of Ubiquiti devices."""

import zlib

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

DEVICE_MAC = "02:00:00:00:51:04"
PADDING = 64 * 1024  # ap51-flash pads the image with zeros

ENV = {
    "bootdelay": "0",
    # hardcoded in ap51-flash
    "ipaddr": "192.168.1.20",
    "serverip": "192.168.1.25",
    "netmask": "255.255.255.0",
    # ap51-flash only accepts answers from this port
    "tftpsrcp": "69",
    "fw_addr": FIRMWARE_ADDR,
    "recovery": "if tftpsrv $loadaddr; then "
    "if itest.l *$loadaddr == 0x544e4255 || itest.l *$loadaddr == 0x4e45504f; then "
    "erase $fw_addr +$filesize && cp.b $loadaddr $fw_addr $filesize && reset; "
    "else echo test: no UBNT or OPEN image; fi; fi",
    # ap51-flash takes an ARP packet after 10 s of silence as sign that the new
    # firmware runs
    "bootcmd": "if crc32 -v $fw_addr $fw_size $fw_crc; then "
    f"echo {BOOT_OK}; sleep 11; ping $serverip; else run recovery; fi",
}


def build_boot_loader(options):
    return build_uboot(options, "tftp_server")


def env(firmware):
    return {
        **ENV,
        "fw_size": f"{len(firmware):x}",
        "fw_crc": f"{zlib.crc32(firmware):08x}",
    }


@pytest.mark.parametrize(
    ("size", "magic", "content"),
    [
        pytest.param(600 * 1024 + 123, b"UBNT", [], id="ubnt"),
        pytest.param(600 * 1024 + 123, b"OPEN", [], id="open"),
        pytest.param(600 * 1024 + 123, b"UBNT", [broken_firmware()], id="upgrade"),
        pytest.param(10 * PADDING, b"UBNT", [], id="no-padding"),
        pytest.param(8 * 1024 * 1024 - 5, b"UBNT", [], id="large"),
    ],
)
def test_ubnt(bench, size, magic, content):
    image = images.ubnt_image(size, magic=magic)
    firmware = images.pad(image, images.round_up(len(image), PADDING))
    flash = flash_image(bench.boot_loader, env(firmware), content)
    uboot = UBoot(bench, flash)
    uboot.start(image, DEVICE_MAC)

    bench.wait_ap51("device type 'ubiquiti' detected")
    bench.wait_ap51("image successfully transmitted")
    bench.wait_ap51("ubiquiti: flash complete")
    uboot.check_flashed(flash, firmware)


def test_ubnt_no_image(bench):
    """ap51-flash only has a CE01 image."""
    flash = flash_image(bench.boot_loader, env(images.ubnt_image(PADDING)))
    uboot = UBoot(bench, flash)
    uboot.start(images.CeFirmware(["OM2P"]).data, DEVICE_MAC)

    bench.wait_no_image("ubiquiti")
    uboot.check_untouched(flash)
