# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""U-Boot with a network console, as on the Alfa Network AP121F."""

import struct
import zlib

import pytest

from uboot import (
    BOOT_OK,
    FIRMWARE_ADDR,
    UBoot,
    broken_firmware,
    build_uboot,
    flash_image,
    payload,
)

AP121F_MAC = "00:03:7f:09:0b:ad"  # hardcoded in ap51-flash
TFTP_BLOCK = 512

# fw_upg is unchanged from the AP121F. The recovery script replaces the one
# which starts the network console with a button.
ENV = {
    "bootdelay": "0",
    "ipaddr": "192.168.1.1",
    "serverip": "192.168.1.2",
    "netmask": "255.255.255.0",
    "autoload": "no",
    "hostname": "u-boot_alfa-ap121f",
    "bootfile": "firmware.bin",
    "fw_addr": FIRMWARE_ADDR,
    "fw_upg": "if ping $serverip; then tftp $loadaddr $bootfile && "
    "erase $fw_addr +$filesize && cp.b $loadaddr $fw_addr $filesize && "
    "echo DONE! Firmware upgraded!; "
    "else echo ERROR! $serverip is not reachable!; fi",
    "recovery": "if ping $serverip; then setenv ncip $serverip; "
    "setenv stdin nc; setenv stderr serial,nc; setenv stdout serial,nc; "
    "else poweroff; fi",
    "bootcmd": f"if iminfo $fw_addr; then echo {BOOT_OK}; poweroff; "
    "else run recovery; fi",
}


def build_boot_loader(options):
    return build_uboot(options, "netconsole")


def uimage(size):
    """Legacy U-Boot image (arm64 Linux kernel, uncompressed)"""
    data = payload(size - 64, "firmware")

    def header(crc):
        return struct.pack(
            ">7I4B32s",
            0x27051956,
            crc,
            0,
            len(data),
            0,
            0,
            zlib.crc32(data),
            *(5, 22, 2, 0),
            b"ap51-flash test",
        )

    return header(zlib.crc32(header(0))) + data


@pytest.mark.parametrize(
    ("size", "content"),
    [
        pytest.param(600 * 1024 + 123, [], id="empty"),
        pytest.param(600 * 1024 + 123, [broken_firmware()], id="upgrade"),
        pytest.param(1000 * TFTP_BLOCK, [], id="full-block"),
        pytest.param(14 * 1024 * 1024, [], id="large"),
    ],
)
def test_ap121f(bench, size, content):
    firmware = uimage(size)
    flash = flash_image(bench.boot_loader, ENV, content)
    uboot = UBoot(bench, flash)
    uboot.start(firmware, AP121F_MAC)

    bench.wait_ap51("device type 'Alfa Network AP121F' detected")
    bench.wait_ap51("image successfully transmitted")
    bench.wait_ap51("Alfa Network AP121F: flash complete. Rebooting")
    bench.wait_poweroff()
    uboot.check_flashed(flash, firmware)


def test_ap121f_wrong_mac(bench):
    """Only the fixed AP121F MAC address is accepted."""
    flash = flash_image(bench.boot_loader, ENV)
    uboot = UBoot(bench, flash)
    uboot.start(uimage(600 * 1024 + 123), "02:00:00:00:51:03")

    bench.wait_poweroff()
    assert "is not alive" in bench.console()
    assert "detected" not in bench.ap51.output()
    uboot.check_untouched(flash)
