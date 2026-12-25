# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""U-Boot for the QEMU arm64 virt machine."""

import hashlib
import os
import shutil
import subprocess
import tarfile
import urllib.request
import zlib
from pathlib import Path

import pytest

from bootloader import HERE, cached_build, fingerprint, log, run

UBOOT_URL = "https://source.denx.de/u-boot/u-boot.git"
UBOOT_VERSION = "v2026.10"
UBOOT_DEFCONFIG = "qemu_arm64_defconfig"
TOOLCHAIN_URL = (
    "https://mirrors.edge.kernel.org/pub/tools/crosstool/files/bin/x86_64/"
    "14.2.0/x86_64-gcc-14.2.0-nolibc-aarch64-linux.tar.xz"
)

# second flash bank (nor1) of the QEMU virt machine
FLASH_SIZE = 64 * 1024 * 1024
ERASE_SIZE = 256 * 1024
ENV_OFFSET = 0
ENV_SIZE = 0x40000
FIRMWARE_OFFSET = 0x80000
FIRMWARE_ADDR = f"{0x04000000 + FIRMWARE_OFFSET:#x}"

# printed by the boot scripts of the tests without flashit
BOOT_OK = "test: firmware is valid"


def latest_uboot_version():
    out = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", UBOOT_URL, "v20*"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    tags = [line.split("refs/tags/")[1] for line in out.splitlines()]
    return max(t for t in tags if "-rc" not in t)


def toolchain(workdir):
    """CROSS_COMPILE prefix for aarch64, downloaded when none is installed."""
    if os.environ.get("CROSS_COMPILE"):
        return os.environ["CROSS_COMPILE"]
    if shutil.which("aarch64-linux-gnu-gcc"):
        return "aarch64-linux-gnu-"

    dest = workdir / "toolchain"
    if not dest.is_dir():
        log(f"downloading {TOOLCHAIN_URL}")
        archive = workdir / "toolchain.tar.xz"
        urllib.request.urlretrieve(TOOLCHAIN_URL, archive)
        tmp = workdir / "toolchain.tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        with tarfile.open(archive) as tar:
            tar.extractall(tmp, filter="data")
        tmp.rename(dest)
        archive.unlink()
    return f"{dest}/gcc-14.2.0-nolibc/aarch64-linux/bin/aarch64-linux-"


def patches():
    return sorted((HERE / "patches").glob("*.patch"))


def uboot_source(workdir, version):
    """Clean U-Boot tree of the given version with the patches applied."""
    src = workdir / f"u-boot-{version}"
    stamp = fingerprint(*patches())
    stamp_file = src / ".flashit-patches"

    if not src.is_dir():
        log(f"cloning U-Boot {version}")
        run(
            [
                "git",
                "-c",
                "advice.detachedHead=false",
                "clone",
                "-q",
                "--depth",
                "1",
                "--branch",
                version,
                UBOOT_URL,
                src,
            ]
        )
    elif stamp_file.exists() and stamp_file.read_text() == stamp:
        return src
    else:
        run(["git", "-C", src, "checkout", "-q", "-f", "HEAD"])
        run(["git", "-C", src, "clean", "-q", "-f", "-d", "-x"])

    for patch in patches():
        run(["git", "-C", src, "apply", patch])
    stamp_file.write_text(stamp)
    return src


def compile_uboot(workdir, version, config):
    src = uboot_source(workdir, version)
    out = workdir / f"build-{config}-{version}"
    make = ["make", "-s", "-C", src, f"O={out}", f"CROSS_COMPILE={toolchain(workdir)}"]

    log(f"building U-Boot {version} ({config})")
    run([*make, UBOOT_DEFCONFIG])
    run(
        [
            src / "scripts/kconfig/merge_config.sh",
            "-m",
            "-O",
            out,
            out / ".config",
            HERE / "common.config",
            HERE / f"{config}.config",
        ],
        stdout=subprocess.DEVNULL,
    )
    run([*make, "olddefconfig"])
    run([*make, f"-j{os.cpu_count()}", "all", "u-boot-initial-env"])
    return [out / "u-boot.bin", out / "u-boot-initial-env"]


def build_uboot(options, config):
    """Directory with a U-Boot built with the options of <config>.config."""
    version = options.uboot_version
    if version == "latest":
        version = latest_uboot_version()
    return cached_build(
        options.workdir / "boot-loaders" / f"u-boot-{config}",
        fingerprint(
            version,
            os.environ.get("CROSS_COMPILE", ""),
            Path(__file__),
            HERE / "common.config",
            HERE / f"{config}.config",
            *patches(),
        ),
        lambda: compile_uboot(options.workdir, version, config),
    )


def payload(size, seed):
    out = bytearray()
    block = hashlib.sha256(seed.encode()).digest()
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


def broken_firmware():
    return FIRMWARE_OFFSET, payload(4 * ERASE_SIZE, "old firmware")


def env_image(build, overrides):
    """Environment in the flash format: CRC32, then NUL separated variables."""
    env = {}
    for line in (build / "u-boot-initial-env").read_text().splitlines():
        key, sep, val = line.partition("=")
        if sep:
            env[key] = val
    env.update(overrides)

    data = b"".join(f"{k}={v}".encode() + b"\0" for k, v in env.items()) + b"\0"
    data = data.ljust(ENV_SIZE - 4, b"\xff")
    if len(data) != ENV_SIZE - 4:
        raise ValueError("environment too large")
    return zlib.crc32(data).to_bytes(4, "little") + data


def flash_image(build, env, content=()):
    """Second flash bank: the environment and (offset, data) from content"""
    flash = bytearray(b"\xff" * FLASH_SIZE)
    for offset, data in ((ENV_OFFSET, env_image(build, env)), *content):
        flash[offset : offset + len(data)] = data
    return bytes(flash)


class UBoot:
    """U-Boot on a test bench"""

    def __init__(self, bench, flash):
        self.bench = bench
        self.flash_path = bench.rundir / "flash.img"
        self.flash_path.write_bytes(flash)

    def start(self, image, mac):
        self.bench.start(
            image,
            [
                "qemu-system-aarch64",
                *("-machine", "virt", "-cpu", "cortex-a57", "-m", "512"),
                *("-bios", self.bench.boot_loader / "u-boot.bin"),
                *("-drive", f"if=pflash,format=raw,index=1,file={self.flash_path}"),
            ],
            "virtio-net-pci",
            mac,
        )

    def flash(self):
        self.bench.stop_qemu()
        return self.flash_path.read_bytes()

    def check_flashed(self, before, firmware):
        """U-Boot must have written the firmware and nothing else"""
        console = self.bench.console()
        after = self.flash()
        if f"\n{BOOT_OK}" not in console:
            pytest.fail("U-Boot found no valid firmware after the reset")

        # no assert on the data, pytest would print the difference
        end = FIRMWARE_OFFSET + len(firmware)
        if after[FIRMWARE_OFFSET:end] != firmware:
            pytest.fail("firmware not in flash")
        erase_end = -(-end // ERASE_SIZE) * ERASE_SIZE
        if after[end:erase_end].count(0xFF) != erase_end - end:
            pytest.fail("last erase block was not erased")
        if (
            after[:FIRMWARE_OFFSET] != before[:FIRMWARE_OFFSET]
            or after[erase_end:] != before[erase_end:]
        ):
            pytest.fail("flash outside of the firmware was changed")

    def check_untouched(self, before):
        if self.flash() != before:
            pytest.fail("flash was written")
