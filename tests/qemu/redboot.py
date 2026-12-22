# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""RedBoot for the MIPS Malta board of QEMU."""

import bz2
import hashlib
import os
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path

from bootloader import HERE, BuildError, cached_build, fingerprint, log, run

ECOS_URL = (
    "https://sourceware.org/pub/ecos/releases/ecos-3.0/ecos-3.0.i386linux.tar.bz2"
)
ECOS_SHA256 = "be9ff2309a42d4d8a119e56ee1ec805dcc7a45dd18953afbf95cd66eba265c9f"
ECOSCONFIG_URL = "https://www.ecoscentric.com/snapshots/ecosconfig-100305.bz2"
ECOSCONFIG_SHA256 = "1536e45bf938c2f1d043087b6191f792cf941be980970f317173527f8db6a792"
ECOS_TARGET = "malta_mips32_4kc"

# has to match the flash driver and redboot.ecm
REDBOOT_SIZE = 0x30000
KERNEL_ADDR = 0x80041000


def download(url, sha256, dest):
    if dest.exists():
        return
    log(f"downloading {url}")
    tmp = dest.with_suffix(".tmp")
    urllib.request.urlretrieve(url, tmp)
    if hashlib.sha256(tmp.read_bytes()).hexdigest() != sha256:
        raise BuildError(f"{tmp}: wrong checksum")
    tmp.rename(dest)


def check_toolchain(prefix):
    if not shutil.which(f"{prefix}gcc"):
        raise BuildError(f"{prefix}gcc not found, install g++-mips-linux-gnu")
    # eCos has a few C++ files
    res = subprocess.run(
        [f"{prefix}gcc", "-x", "c++", "-fsyntax-only", "/dev/null"],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise BuildError(
            f"{prefix}gcc can't compile C++, install g++-mips-linux-gnu or set "
            "CROSS_COMPILE"
        )


def ecosconfig_tool(workdir):
    archive = workdir / "ecosconfig.bz2"
    download(ECOSCONFIG_URL, ECOSCONFIG_SHA256, archive)
    tool = workdir / "ecosconfig"
    if not tool.exists():
        tmp = workdir / "ecosconfig.tmp"
        tmp.write_bytes(bz2.decompress(archive.read_bytes()))
        tmp.chmod(0o755)
        tmp.rename(tool)
    try:
        run([tool, "--version"], stdout=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError) as e:
        raise BuildError(
            f"{tool} doesn't run, the 32 bit libstdc++ is needed (lib32stdc++6)"
        ) from e
    return tool


def patches():
    return sorted((HERE / "redboot/patches").glob("*.patch"))


def ecos_source(workdir):
    """Clean eCos tree with the patches applied."""
    src = workdir / "ecos-3.0"
    stamp = fingerprint(*patches())
    stamp_file = src / ".ap51-flash-patches"
    if stamp_file.exists() and stamp_file.read_text() == stamp:
        return src

    archive = workdir / "ecos-3.0.tar.bz2"
    download(ECOS_URL, ECOS_SHA256, archive)
    shutil.rmtree(src, ignore_errors=True)
    with tarfile.open(archive) as tar:
        tar.extractall(workdir, filter="data")
    for patch in patches():
        run(["patch", "-s", "-p1", "-d", src, "-i", patch])
    stamp_file.write_text(stamp)
    return src


def compile_redboot(workdir, prefix):
    check_toolchain(prefix)
    tool = ecosconfig_tool(workdir)
    src = ecos_source(workdir)
    out = workdir / "build-redboot"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()

    log("building RedBoot")
    env = {**os.environ, "ECOS_REPOSITORY": str(src / "packages")}
    with open(out / "build.log", "w") as build_log:
        kw = {"cwd": out, "env": env, "stdout": build_log, "stderr": build_log}
        try:
            for args in (
                ("new", ECOS_TARGET, "redboot"),
                ("add", "CYGPKG_IO_FLASH", "CYGPKG_IO_ETH_DRIVERS"),
                ("import", HERE / "redboot/redboot.ecm"),
                ("tree",),
            ):
                run([tool, *args], **kw)
            # the generated makefiles don't support parallel builds
            run(
                [
                    "make",
                    f"CC={prefix}gcc",
                    f"AR={prefix}ar",
                    f"OBJCOPY={prefix}objcopy",
                ],
                **kw,
            )
        except subprocess.CalledProcessError as e:
            raise BuildError(f"RedBoot build failed, see {build_log.name}") from e

    redboot = out / "redboot.bin"
    run([f"{prefix}objcopy", "-O", "binary", out / "install/bin/redboot.elf", redboot])
    if redboot.stat().st_size > REDBOOT_SIZE - 4:
        raise BuildError("RedBoot is too large for its flash partition")

    kernel = out / "kernel.elf"
    run(
        [
            f"{prefix}gcc",
            *[
                "-EL",
                "-mips32",
                "-msoft-float",
                "-mno-abicalls",
                "-fno-pic",
                "-no-pie",
                "-G0",
                "-O2",
            ],
            *["-Wall", "-ffreestanding", "-fno-stack-protector", "-nostdlib"],
            "-Wl,--build-id=none,-e,_start",
            f"-Wl,-Ttext={KERNEL_ADDR:#x}",
            *("-o", kernel, HERE / "redboot/kernel.c"),
        ]
    )
    run(
        [
            f"{prefix}objcopy",
            *("-O", "binary", "-j", ".text", "-j", ".rodata*"),
            kernel,
            out / "kernel.bin",
        ]
    )
    return [redboot, out / "kernel.bin"]


def build_redboot(options):
    """Directory with RedBoot and the test kernel."""
    workdir = options.workdir / "redboot"
    workdir.mkdir(exist_ok=True)
    prefix = os.environ.get("CROSS_COMPILE", "mips-linux-gnu-")
    return cached_build(
        options.workdir / "boot-loaders/redboot",
        fingerprint(
            prefix,
            Path(__file__),
            HERE / "redboot/redboot.ecm",
            HERE / "redboot/kernel.c",
            *patches(),
        ),
        lambda: compile_redboot(workdir, prefix),
    )
