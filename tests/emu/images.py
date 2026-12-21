# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Generators for all image containers ap51-flash understands."""

import hashlib
import random
import struct

HDR_SIZE = 64 * 1024
FLASH_PAGE_SIZE = 0x10000


def payload(size, seed):
    """Deterministic pseudo random data."""
    return random.Random(seed).randbytes(size)


def pad(data, size, fill=b"\0"):
    if len(data) > size:
        raise ValueError("data too large for padding")
    return data + fill * (size - len(data))


def round_up(size, page=FLASH_PAGE_SIZE):
    return (size + page - 1) // page * page


def md5(data):
    return hashlib.md5(data).hexdigest()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fwupgrade_cfg(sections, crlf=False):
    """Build a fwupgrade.cfg.

    sections: list of (tag, {key: value}) as parsed by U-Boot's flashit.
    """
    lines = []
    for tag, values in sections:
        lines.append(f"[{tag}]")
        for key, value in values.items():
            lines.append(f"{key}={value}")
    nl = "\r\n" if crlf else "\n"
    return (nl.join(lines) + nl).encode()


def ce_image(models, files, version=1):
    """Combined ext image ("CE"): header, file table, files after 64 KiB.

    models: model names stored in the header (comma separated there)
    files:  list of (name, data)
    """
    names = ",".join(models)
    if version == 0:
        hdr = f"CE{names:<10}{len(files):02x}".encode()
        if len(names) > 10:
            raise ValueError("CE00 model list too long")
        for name, data in files:
            if len(name) > 20:
                raise ValueError("CE00 file name too long")
            hdr += f"{name:<20}{len(data):08x}".encode()
    elif version == 1:
        if len(names) > 32:
            raise ValueError("CE01 model list too long")
        hdr = f"CE01{names:<32}{len(files):02x}".encode()
        for name, data in files:
            if len(name) > 32:
                raise ValueError("CE01 file name too long")
            hdr += f"{name:<32}{len(data):08x}{md5(data)}".encode()
    else:
        raise ValueError("unknown CE version")

    return pad(hdr, HDR_SIZE) + b"".join(data for _, data in files)


class CeFirmware:
    """A CE image for one or more models with kernel/rootfs and cfgs.

    Keeps the expected content of every file, so the emulated device can
    compare what it received.
    """

    def __init__(
        self,
        models,
        kernel_size=70000,
        rootfs_size=150000,
        version=1,
        sig=False,
        generic_cfg=False,
        header_models=None,
        checksums=("filemd5sum",),
        crlf=False,
        seed=1,
    ):
        self.models = list(models)
        self.files = {}
        self.kernel = payload(kernel_size, f"kernel-{seed}")
        self.rootfs = payload(rootfs_size, f"rootfs-{seed}")
        self.files["kernel"] = self.kernel
        self.files["rootfs"] = self.rootfs

        def file_section(tag, name, data):
            values = {"filename": name}
            for key in checksums:
                if key == "filemd5sum":
                    values[key] = md5(data)
                elif key == "filesha256sum":
                    values[key] = sha256(data)
            values["flashaddr"] = "0x0"
            return tag, values

        self.cfg = fwupgrade_cfg(
            [
                file_section("kernel", "kernel", self.kernel),
                file_section("rootfs", "rootfs", self.rootfs),
                ("bootconf", {"cmd_success": "reset"}),
            ],
            crlf=crlf,
        )

        entries = []
        cfg_names = (
            ["fwupgrade.cfg"]
            if generic_cfg
            else [f"fwupgrade.cfg-{m}" for m in self.models]
        )
        for name in cfg_names:
            entries.append((name, self.cfg))
            if sig:
                entries.append((name + ".sig", payload(512, f"sig-{name}-{seed}")))
        entries += [("kernel", self.kernel), ("rootfs", self.rootfs)]
        self.entries = entries

        for name, data in entries:
            self.files.setdefault(name, data)

        if header_models is None:
            header_models = self.models
        self.data = ce_image(header_models, entries, version=version)

    def cfg_for(self, model):
        return self.files.get(f"fwupgrade.cfg-{model}", self.files.get("fwupgrade.cfg"))

    def sig_for(self, model):
        return self.files.get(
            f"fwupgrade.cfg-{model}.sig", self.files.get("fwupgrade.cfg.sig")
        )


def ci_image(kernel, rootfs):
    """Combined image ("CI") for RedBoot."""
    hdr = f"CI{len(kernel):08x}{len(rootfs):08x}".encode()
    return pad(hdr, HDR_SIZE) + kernel + rootfs


def ubnt_image(size, magic=b"UBNT", seed=1):
    return magic + payload(size - len(magic), f"ubnt-{seed}")


def uboot_image(size, seed=1):
    return b"\x27\x05\x19\x56" + payload(size - 4, f"uboot-{seed}")


def zyxel_image(kernel, rootfs, model=b"NBG6617"):
    hdr = struct.pack("!II", 0x12345678, len(rootfs))
    hdr += pad(b"V1.00(ABCS.0)\0", 32, b"\xff")
    hdr += struct.pack("!I", 0xCAFE)
    hdr += pad(model + b"\0", 64, b"\xff")
    hdr += struct.pack("!II", 0x87654321, len(kernel))
    return pad(hdr, HDR_SIZE, b"\xff") + kernel + rootfs
