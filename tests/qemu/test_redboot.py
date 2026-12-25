# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""RedBoot with its telnet console, for flashes with 4 MB and 8 MB."""

import array
import dataclasses
import lzma
import re
import struct
import time

import pytest

from harness import images
from redboot import KERNEL_ADDR, REDBOOT_SIZE, build_redboot

KIB = 1024
MIB = 1024 * KIB

# has to match the flash driver and redboot.ecm
CFI_FLASH_SIZE = 4 * MIB
BLOCK_SIZE = 64 * KIB
RAM_FLASH_OFFSET = 128 * MIB
RAM_FLASH_MAGIC = 0x384D4221
RAM_SIZE = 256 * MIB

KERNEL_CODE_SIZE = 0x1000

DEVICE_MAC = "02:00:00:00:51:02"


def build_boot_loader(options):
    return build_redboot(options)


def kernel_image(build):
    """LZMA compressed test kernel"""
    code = (build / "kernel.bin").read_bytes()
    data = images.payload(200 * KIB + 123, "kernel")
    checksum = 0
    for b in data:
        checksum = (checksum * 31 + b) & 0xFFFFFFFF

    raw = images.pad(code, KERNEL_CODE_SIZE)
    raw += struct.pack("<II", len(data), checksum) + data
    return lzma.compress(raw, format=lzma.FORMAT_ALONE)


def cfi_flash_image(build, ram_flash):
    redboot = (build / "redboot.bin").read_bytes().ljust(REDBOOT_SIZE - 4, b"\xff")
    redboot += struct.pack("<I", RAM_FLASH_MAGIC if ram_flash else 0xFFFFFFFF)

    # QEMU swaps the words of the boot flash of a little endian board at startup
    words = array.array("I", redboot)
    words.byteswap()
    return words.tobytes().ljust(CFI_FLASH_SIZE, b"\xff")


def fis_directory(flash):
    """{name: (flash_base, mem_base, size, entry_point, data_length)}"""
    entries = {}
    directory = flash[-BLOCK_SIZE:]
    for pos in range(0, 8 * 256, 256):
        name = directory[pos : pos + 16]
        if name[0] != 0xFF:
            entries[name.split(b"\0")[0].decode(errors="replace")] = struct.unpack_from(
                "<5I", directory, pos + 16
            )
    return entries


@dataclasses.dataclass
class Flash:
    base: int
    size: int

    @property
    def in_ram(self):
        return self.size != CFI_FLASH_SIZE


FLASH_4MB = Flash(0xBFC00000, 4 * MIB)
FLASH_8MB = Flash(0xA8000000, 8 * MIB)


class RedBoot:
    """RedBoot on a test bench"""

    def __init__(self, bench, flash):
        self.bench = bench
        self.flash = flash
        self.cfi_path = bench.rundir / "flash-cfi.img"
        self.ram_path = bench.rundir / "ram.img"

        self.cfi_path.write_bytes(cfi_flash_image(bench.boot_loader, flash.in_ram))
        with open(self.ram_path, "wb") as f:
            f.truncate(RAM_SIZE)
            if flash.in_ram:
                f.seek(RAM_FLASH_OFFSET)
                f.write(b"\xff" * flash.size)

    def start(self, image):
        self.bench.start(
            image,
            [
                "qemu-system-mipsel",
                *("-machine", "malta,memory-backend=ram", "-cpu", "4Kc"),
                *("-m", f"{RAM_SIZE // MIB}M"),
                "-object",
                (
                    f"memory-backend-file,id=ram,size={RAM_SIZE},share=on,"
                    f"mem-path={self.ram_path}"
                ),
                *("-drive", f"if=pflash,format=raw,file={self.cfi_path}"),
            ],
            "pcnet",
            DEVICE_MAC,
        )

    def wait_kernel(self):
        deadline = time.monotonic() + self.bench.timeout
        while not (m := re.search(r"test kernel: (\w+)\s", self.bench.console())):
            assert time.monotonic() < deadline, "RedBoot didn't boot the new kernel"
            assert self.bench.qemu.poll() is None, "QEMU exited"
            time.sleep(0.1)
        assert m[1] == "OK", "the booted kernel is corrupted"

    def read_flash(self):
        self.bench.stop_qemu()
        if not self.flash.in_ram:
            return self.cfi_path.read_bytes()

        with open(self.ram_path, "rb") as f:
            f.seek(RAM_FLASH_OFFSET)
            data = f.read(self.flash.size)
        (self.bench.rundir / "flash.img").write_bytes(data)
        return data


def check_flash(flash, content, kernel, rootfs):
    fis = fis_directory(content)
    for name, data in (("vmlinux.bin.l7", kernel), ("rootfs", rootfs)):
        assert name in fis
        flash_base, _, size, _, _ = fis[name]
        offset = flash_base - flash.base
        # no assert on the data, pytest would print the difference
        if size < len(data) or content[offset : offset + len(data)] != data:
            pytest.fail(f"{name} not in flash")

    _, mem_base, _, entry_point, _ = fis["vmlinux.bin.l7"]
    assert mem_base == KERNEL_ADDR
    assert entry_point == KERNEL_ADDR


@pytest.mark.parametrize(
    ("flash", "rootfs_size"),
    [
        pytest.param(FLASH_4MB, 400 * KIB + 45, id="4mb"),
        pytest.param(FLASH_8MB, 400 * KIB + 45, id="8mb"),
        # doesn't fit in 4 MB
        pytest.param(FLASH_8MB, 5 * MIB, id="8mb-large"),
    ],
)
def test_flash(bench, flash, rootfs_size):
    kernel = kernel_image(bench.boot_loader)
    rootfs = images.payload(rootfs_size, "rootfs")
    redboot = RedBoot(bench, flash)
    redboot.start(images.ci_image(kernel, rootfs))

    bench.wait_ap51("device type 'redboot' detected")
    bench.wait_ap51("redboot: flash complete")
    redboot.wait_kernel()
    check_flash(flash, redboot.read_flash(), kernel, rootfs)


def test_image_too_large(bench):
    kernel = kernel_image(bench.boot_loader)
    redboot = RedBoot(bench, FLASH_4MB)
    redboot.start(images.ci_image(kernel, images.payload(5 * MIB, "rootfs")))

    bench.wait_ap51("device type 'redboot' detected")
    bench.wait_ap51("exceeds device capacity")
    # nothing must follow
    time.sleep(2)
    # the first partition holds RedBoot
    firmware = redboot.read_flash()[REDBOOT_SIZE:]
    assert firmware.count(0xFF) == len(firmware), "flash was written"
