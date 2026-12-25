# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Command line handling."""

import socket
import struct

import pytest

from harness import images
from harness.ap51 import run
from harness.netns import VethPair, ip


def test_version(ap51_binary):
    res = run(ap51_binary, ["-v"])
    assert res.returncode == 0
    assert res.stdout.startswith("ap51-flash (")


def test_help(ap51_binary):
    res = run(ap51_binary, ["-h"])
    assert res.returncode == 0
    assert "Usage:" in res.stderr
    for desc in (
        "uboot image",
        "ubiquiti image",
        "combined image",
        "combined ext image",
        "Zyxel image",
    ):
        assert f" * {desc}\n" in res.stderr


def test_no_interface(ap51_binary):
    res = run(ap51_binary, [])
    assert res.returncode != 0
    assert "no interface specified" in res.stderr


@pytest.mark.parametrize(
    "mac",
    [
        "00:11:22:33:44:5g",
        "00:11:22:33:44:-5",
        "00:11:22:33:44: 5",
        "00:11:22:33:44:0x5",
        " 00:11:22:33:44:55",
        "00:11:22-33-44-55",
        "00:11:22:33:44",
        "00:11:22:33:44:55:66",
        "garbage",
    ],
)
def test_bad_mac(ap51_binary, mac):
    res = run(ap51_binary, ["-m", mac, "eth0", "image.bin"])
    assert res.returncode != 0
    assert f"could not add MAC address to allowlist: {mac}" in res.stderr


def test_no_image(ap51_binary, tmp_path):
    link = VethPair()
    try:
        res = run(ap51_binary, [link.host])
    finally:
        link.delete()
    assert res.returncode != 0
    assert "no images specified" in res.stderr


def test_unsupported_image(ap51_binary, tmp_path):
    path = tmp_path / "random.bin"
    path.write_bytes(images.payload(70000, "random"))
    res = run(ap51_binary, ["eth0", path])
    assert res.returncode != 0
    assert f"Unsupported image '{path}': ignoring file" in res.stderr
    assert "no images specified" in res.stderr


def test_missing_image(ap51_binary, tmp_path):
    path = tmp_path / "missing.bin"
    res = run(ap51_binary, ["eth0", path])
    assert res.returncode != 0
    assert f"can't open image file '{path}'" in res.stderr


def zyxel_wrapped_sizes():
    """The 32 bit sum of the header sizes wraps to the size of the file."""
    data = bytearray(images.zyxel_image(b"k" * 1000, b"r" * 1000))
    struct.pack_into("!I", data, 4, 0xFFFFFF00)  # rootfs size
    struct.pack_into("!I", data, 112, 0x100 + 2000)  # kernel size
    return bytes(data)


def ce_header(name, size):
    """CE header with one file, which can claim any size."""
    return f"CE01{'OM2P':<32}01{name:<32}{size:08x}{'0' * 32}".encode()


@pytest.mark.parametrize(
    "data",
    [
        b"CI00010000",  # truncated header
        images.pad(b"CI0001000000010000", 64 * 1024),  # sizes beyond file
        images.pad(b"CI00001000zzzzzzzz", 200000),  # rootfs size is no number
        images.pad(b"CE01OM2P", 100),  # no file table
        # files beyond the image
        images.pad(ce_header("fwupgrade.cfg", 0xFFFFFFFF), 64 * 1024 + 100),
        images.pad(ce_header("kernel", 101), 64 * 1024 + 100),
        zyxel_wrapped_sizes(),
    ],
    ids=[
        "ci-short",
        "ci-oversize",
        "ci-bad-size",
        "ce-short",
        "ce-cfg-oversize",
        "ce-kernel-oversize",
        "zyxel-wrapped-sizes",
    ],
)
def test_malformed_image(ap51_binary, tmp_path, data):
    path = tmp_path / "bad.bin"
    path.write_bytes(data)
    res = run(ap51_binary, ["eth0", path])
    assert res.returncode != 0
    assert "Unsupported image" in res.stderr


@pytest.mark.parametrize("size", [2 << 30, (4 << 30) + (1 << 20)], ids=["2G", "4G+1M"])
def test_too_large_image(ap51_binary, tmp_path, size):
    path = tmp_path / "large.bin"
    with path.open("wb") as f:
        f.write(b"UBNT")
        f.truncate(size)  # sparse, needs no disk space
    res = run(ap51_binary, ["eth0", path])
    assert res.returncode != 0
    assert f"Image '{path}' is too large to process" in res.stderr
    assert "no images specified" in res.stderr


def test_missing_interface(ap51_binary, tmp_path):
    path = tmp_path / "ubnt.bin"
    path.write_bytes(images.ubnt_image(70000))
    res = run(ap51_binary, ["doesnotexist0", path])
    assert res.returncode != 0
    assert "interface does not exist: doesnotexist0" in res.stderr


def test_interface_down(ap51_binary, tmp_path):
    path = tmp_path / "ubnt.bin"
    path.write_bytes(images.ubnt_image(70000))
    link = VethPair()
    try:
        ip("link", "set", "dev", link.dev, "down")
        ip("link", "set", "dev", link.host, "down")
        res = run(ap51_binary, [link.host, path])
    finally:
        link.delete()
    assert res.returncode != 0
    assert "is not up & running" in res.stderr


def test_interface_index(ap51_binary, tmp_path):
    """The interface can also be given by its number."""
    path = tmp_path / "ubnt.bin"
    path.write_bytes(images.ubnt_image(70000))
    link = VethPair()
    try:
        ip("link", "set", "dev", link.host, "down")
        res = run(ap51_binary, [socket.if_nametoindex(link.host), path])
    finally:
        link.delete()
    assert res.returncode != 0
    assert f"interface is not up & running: {link.host}" in res.stderr
