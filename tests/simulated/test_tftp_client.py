# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""TFTP client mode: the boot loader downloads the firmware (flashit)."""

import struct
from dataclasses import dataclass

import pytest

from emu import packets as pk
from emu.bootloaders import TftpClientDevice
from emu.device import Link
from harness import images

OM_SERVER = "192.168.100.8"
OM_DEVICE = "192.168.100.9"
DEV_MAC = "02:00:00:00:00:01"


@dataclass
class Model:
    desc: str  # router type name printed by ap51-flash
    tha: bytes  # target hardware address of the ARP request
    image_desc: str = None  # model name in the CE image, if different

    @property
    def ce_name(self):
        return self.image_desc or self.desc


def a(text):
    """Model string in the ARP target hardware address, NUL padded."""
    return text.encode().ljust(6, b"\0")


CE_MODELS = [
    Model("A40", a("A40"), "A60"),
    Model("A42", a("A42")),
    Model("A60", a("A60")),
    Model("A62", a("A62")),
    Model("AP440", bytes.fromhex("f8d9b8000301")),
    Model("AP840", bytes.fromhex("f8d9b8000101")),
    Model("AP840E", bytes.fromhex("f8d9b8000201")),
    Model("D200", a("D200")),
    Model("G200", a("G200")),
    Model("MR1750", a("MR1750")),
    Model("MR600", a("MR600")),
    Model("MR600", b"MR600\x42"),
    Model("MR900", a("MR900")),
    Model("MR900", b"MR900\x07"),
    Model("OM2P", a("")),
    Model("OM2P", a("OM2PV4")),
    Model("OM5P", a("OM5P")),
    Model("OM5P-AC", a("OM5PAC"), "OM5PAC"),
    Model("OM5P-AN", a("OM5PAN"), "OM5P"),
    Model("P60", a("P60")),
    Model("PA300", a("PA300")),
    Model("PA1200", a("PA1200")),
    Model("PA1200", a("RK1200")),
    Model("PA2200", a("PA2200")),
    Model("PA2200", a("RK2100")),
    Model("PAX1800", a("PAX180")),
    Model("PAX1800v2", a("PAX182")),
    Model("PAX1800-Lite", a("PAX18L")),
    Model("PAX5400", a("PAX540")),
    Model("TW420", bytes.fromhex("f8d9b8000401")),
]


def model_id(model):
    return f"{model.desc}-{model.tha.hex()}"


def flashit_device(env, model, mac=DEV_MAC, ip=OM_DEVICE, **kw):
    return env.device(
        TftpClientDevice, mac, ip, OM_SERVER, model.tha, cfg_name="fwupgrade.cfg", **kw
    )


def check_flashed(dev, fw):
    assert dev.flash == {"kernel": fw.kernel, "rootfs": fw.rootfs}
    assert dev.requests == ["fwupgrade.cfg", "kernel", "rootfs"]


@pytest.mark.parametrize("model", CE_MODELS, ids=model_id)
def test_ce_model(env, model):
    """Every CE based model is detected and gets its own fwupgrade.cfg."""
    fw = images.CeFirmware([model.ce_name])
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, model)
    dev.finish(30)

    check_flashed(dev, fw)
    assert dev.received["fwupgrade.cfg"] == fw.cfg_for(model.ce_name)
    ap51.wait_for(rf"device type '{model.desc}' detected")
    ap51.wait_for(r"image successfully transmitted")
    ap51.wait_for(rf"\[02:00:00:00:00:01\]: {model.desc}: flash complete")


def test_unknown_tha_is_ignored(env):
    fw = images.CeFirmware(["OM2P"])
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("unknown", a("XYZ")), arp_timeout=3)
    with pytest.raises(Exception, match="no ARP reply"):
        dev.finish(30)
    assert "detected" not in ap51.output()


@pytest.mark.parametrize("version", [0, 1], ids=["CE00", "CE01"])
@pytest.mark.parametrize("generic_cfg", [False, True], ids=["model-cfg", "generic-cfg"])
def test_ce_formats(env, version, generic_cfg):
    """Old and versioned CE header, per model and generic fwupgrade.cfg."""
    fw = images.CeFirmware(["OM2P"], version=version, generic_cfg=generic_cfg)
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM2P", a("")))
    dev.finish(30)

    check_flashed(dev, fw)
    ap51.wait_for(r"OM2P: flash complete")


@pytest.mark.parametrize(
    "checksums",
    [(), ("filemd5sum",), ("filesha256sum",), ("filemd5sum", "filesha256sum")],
    ids=lambda c: "+".join(c) or "none",
)
def test_cfg_checksums(env, checksums):
    fw = images.CeFirmware(["OM5P"], checksums=checksums)
    env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM5P", a("OM5P")))
    dev.finish(30)
    check_flashed(dev, fw)


def test_cfg_crlf(env):
    """fwupgrade.cfg with DOS line endings."""
    fw = images.CeFirmware(["OM2P"], crlf=True)
    # without a usable fwupgrade.cfg, ap51-flash also waits for this file
    other = ("other", images.payload(5000, "other"))
    data = images.ce_image(fw.models, [*fw.entries, other])
    ap51 = env.start(env.image(data))
    dev = flashit_device(env, Model("OM2P", a("")))
    dev.finish(30)
    check_flashed(dev, fw)
    ap51.wait_for(r"image successfully transmitted")
    ap51.wait_for(r"flash complete")


def test_signature(env):
    """flashit with an installed RSA key also fetches fwupgrade.cfg.sig."""
    fw = images.CeFirmware(["PAX1800"], sig=True)
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("PAX1800", a("PAX180")), verify_sig=True)
    dev.finish(30)

    assert dev.received["fwupgrade.cfg.sig"] == fw.sig_for("PAX1800")
    assert dev.flash == {"kernel": fw.kernel, "rootfs": fw.rootfs}
    # the .sig must not be counted as firmware payload
    ap51.wait_for(r"image successfully transmitted")
    ap51.wait_for(r"flash complete")


@pytest.mark.parametrize(
    "size", [512, 1024, 512 * 3 + 1, 1, 511, 513], ids=lambda s: f"{s}B"
)
def test_block_boundaries(env, size):
    """Files with a size at or around a multiple of the TFTP block size."""
    fw = images.CeFirmware(["OM2P"], kernel_size=size, rootfs_size=size + 7)
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM2P", a("")))
    dev.finish(30)
    check_flashed(dev, fw)
    ap51.wait_for(r"flash complete")


def test_multi_model_image(env):
    """One CE image with several models; each device gets its own cfg."""
    fw = images.CeFirmware(["OM2P", "OM5P", "A60"])
    ap51 = env.start(env.image(fw.data))
    models = [
        Model("OM2P", a("")),
        Model("OM5P", a("OM5P")),
        Model("A40", a("A40"), "A60"),
    ]
    devs = [
        flashit_device(
            env, m, mac=f"02:00:00:00:01:{i:02x}", ip=f"192.168.100.{10 + i}"
        )
        for i, m in enumerate(models)
    ]
    for dev in devs:
        dev.finish(60)
        check_flashed(dev, fw)
    ap51.wait_for(r"flash complete", count=3)

    # every device talks to its own ap51-flash MAC address
    assert len({dev.server_mac for dev in devs}) == 3


def test_concurrent_devices(env):
    """Many devices of the same model are flashed at the same time."""
    fw = images.CeFirmware(["OM5P"])
    ap51 = env.start(env.image(fw.data))
    devs = [
        flashit_device(
            env, Model("OM5P", a("OM5P")), mac=f"02:00:00:00:02:{i:02x}", ip=OM_DEVICE
        )
        for i in range(8)
    ]
    for dev in devs:
        dev.finish(60)
        check_flashed(dev, fw)
    ap51.wait_for(r"OM5P: flash complete", count=len(devs))


def test_source_mac_unique(env):
    """More than 256 devices don't share a source MAC of ap51-flash."""
    env.start(env.image(images.CeFirmware(["OM2P"]).data))
    link = Link(env.link.dev)
    seen = set()
    try:
        for i in range(257):
            mac = bytes.fromhex("02000000") + i.to_bytes(2, "big")
            link.send(
                pk.arp_frame(
                    pk.ARPOP_REQUEST,
                    mac,
                    pk.ip(OM_DEVICE),
                    pk.ZERO_MAC,
                    pk.ip(OM_SERVER),
                )
            )
            while True:
                raw = link.recv(5)
                assert raw, f"no ARP reply for device {i}"
                frame = pk.parse(raw)
                if frame.dst == mac and frame.is_arp:
                    break
            seen.add(frame.sha)
    finally:
        link.close()
    assert len(seen) == 257


def test_packet_loss(env):
    """Lost DATA blocks: the client repeats its last ACK after a timeout."""
    fw = images.CeFirmware(["OM2P"], kernel_size=20000, rootfs_size=30000)
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM2P", a("")), lose_blocks=(1, 2, 5, 39, 40))
    dev.finish(60)
    check_flashed(dev, fw)
    ap51.wait_for(r"tftp repeat block 40, last received ack: 39")
    ap51.wait_for(r"flash complete")


def test_duplicate_acks(env):
    """Duplicate ACKs neither corrupt the transfer nor cause resends."""
    fw = images.CeFirmware(["OM2P"], kernel_size=20000, rootfs_size=30000)
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(
        env, Model("OM2P", a("")), dup_acks=(1, 2, 2, 3, 10, 10, 10, 39, 40, 59)
    )
    dev.finish(60)
    check_flashed(dev, fw)
    ap51.wait_for(r"flash complete")
    # duplicates right after a DATA block are ignored, otherwise every
    # following block would be sent twice (Sorcerer's Apprentice syndrome)
    assert "tftp repeat block" not in ap51.output()


def test_ping(env):
    """ap51-flash answers ICMP echo requests for its address."""
    fw = images.CeFirmware(["OM2P"])
    env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM2P", a("")), ping=True)
    dev.finish(30)
    check_flashed(dev, fw)


def test_completion_timer(env):
    """Without any sign of life after flashing, a timer declares success."""
    fw = images.CeFirmware(["OM2P"], kernel_size=1000, rootfs_size=1000)
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM2P", a("")), reboot_arp=False)
    dev.finish(30)
    check_flashed(dev, fw)
    ap51.wait_for(r"image successfully transmitted")
    assert "flash complete" not in ap51.output()
    ap51.wait_for(r"OM2P: flash complete", timeout=20)


def test_repeated_final_ack(env):
    """A repeated final ACK doesn't count the file again.

    Otherwise, the size of the image is reached before the rootfs was sent.
    """
    fw = images.CeFirmware(["OM2P"], kernel_size=20000, rootfs_size=10000)
    ap51 = env.start(env.image(fw.data))
    # block 40 is the final block of the kernel
    dev = flashit_device(env, Model("OM2P", a("")), dup_acks=(40, 40))
    dev.finish(60)
    check_flashed(dev, fw)
    ap51.wait_for(r"OM2P: flash complete")


def test_missing_file(env):
    """A request for a file that is not in the image is reported."""
    fw = images.CeFirmware(["OM2P"])
    ap51 = env.start(env.image(fw.data))
    dev = env.device(
        TftpClientDevice,
        DEV_MAC,
        OM_DEVICE,
        OM_SERVER,
        a(""),
        filename="nonexistent.bin",
    )
    with pytest.raises(Exception, match="timeout"):
        dev.finish(30)
    ap51.wait_for(r"asks for 'nonexistent.bin' - file not found")


def test_no_image_for_model(env):
    """A CE image without the model of the device."""
    fw = images.CeFirmware(["OM5P"])
    ap51 = env.start(env.image(fw.data))
    dev = flashit_device(env, Model("OM2P", a("")), arp_timeout=3)
    with pytest.raises(Exception, match="no ARP reply"):
        dev.finish(30)
    ap51.wait_for(r"is of type 'OM2P' that we have no image for \(ce\)")


def test_no_image_of_type(env):
    """Device type detected, but no image of its type was given."""
    ap51 = env.start(env.image(images.ubnt_image(70000)))
    dev = flashit_device(env, Model("OM2P", a("")), arp_timeout=3)
    with pytest.raises(Exception, match="no ARP reply"):
        dev.finish(30)
    ap51.wait_for(r"is of type 'OM2P' that we have no image for")


@pytest.mark.parametrize(
    "macstr",
    ["02:00:00:00:03:01", "02-00-00-00-03-01", "2:0:0:0:3:1", "02:00:00:00:03:01\r"],
    ids=["colon", "dash", "unpadded", "trailing-cr"],
)
def test_mac_allowlist(env, macstr):
    fw = images.CeFirmware(["OM2P"])
    allowed = "02:00:00:00:03:01"
    denied = "02:00:00:00:03:02"
    ap51 = env.start(env.image(fw.data), args=["-m", macstr])
    dev_ok = flashit_device(env, Model("OM2P", a("")), mac=allowed)
    dev_denied = flashit_device(env, Model("OM2P", a("")), mac=denied, arp_timeout=3)

    dev_ok.finish(30)
    check_flashed(dev_ok, fw)
    with pytest.raises(Exception, match="no ARP reply"):
        dev_denied.finish(30)
    ap51.wait_for(
        rf"\[{denied}\]: is of type 'OM2P' but MAC does not match "
        r"MAC filter"
    )
    ap51.wait_for(rf"\[{allowed}\]: OM2P: flash complete")


def test_mr500(env):
    """MR500: u-boot image as mr500.bin at 192.168.99.8."""
    img = images.uboot_image(100000)
    ap51 = env.start(env.image(img))
    dev = env.device(
        TftpClientDevice,
        DEV_MAC,
        "192.168.99.9",
        "192.168.99.8",
        b"\0" * 6,
        filename="mr500.bin",
    )
    dev.finish(30)
    assert dev.flash == {"mr500.bin": img}
    ap51.wait_for(r"device type 'MR500 router' detected")
    ap51.wait_for(r"MR500 router: flash complete")


def test_udp_checksum_zero(env):
    """A UDP checksum that computes to 0 is sent as 0xffff (RFC 768)."""
    server, device, sport = "192.168.99.8", "192.168.99.9", 40000
    img = bytearray(images.uboot_image(1024))

    # choose the last word of DATA block 1 so that the ones' complement sum
    # of the datagram is 0xffff, i.e. its checksum computes to 0
    img[510:512] = b"\0\0"
    length = 8 + 4 + 512
    datagram = (
        pk.ip(server)
        + pk.ip(device)
        + struct.pack("!BBH", 0, pk.IPPROTO_UDP, length)
        + struct.pack("!HHHH", 69, sport, length, 0)
        + pk.tftp_data(1, bytes(img[:512]))
    )
    img[510:512] = struct.pack("!H", pk.checksum(datagram))

    ap51 = env.start(env.image(bytes(img)))
    dev = env.device(
        TftpClientDevice,
        DEV_MAC,
        device,
        server,
        b"\0" * 6,
        filename="mr500.bin",
        sport=sport,
    )
    dev.finish(30)
    assert dev.flash == {"mr500.bin": bytes(img)}
    ap51.wait_for(r"MR500 router: flash complete")


@pytest.mark.parametrize("filename", ["ras.bin", "RAS.BIN"])
def test_zyxel(env, filename):
    """Zyxel: the complete Zyxel image is served as ras.bin."""
    img = images.zyxel_image(images.payload(40000, "k"), images.payload(60000, "r"))
    ap51 = env.start(env.image(img))
    dev = env.device(
        TftpClientDevice,
        DEV_MAC,
        "192.168.1.98",
        "192.168.1.99",
        b"\0" * 6,
        filename=filename,
    )
    dev.finish(30)
    assert dev.flash == {filename: img}
    ap51.wait_for(r"device type 'Zyxel' detected")
    ap51.wait_for(r"Zyxel: flash complete")


class RawTftpDevice(TftpClientDevice):
    """Sends raw TFTP datagrams once it knows the address of ap51-flash."""

    def __init__(self, *args, datagrams, **kw):
        super().__init__(*args, **kw)
        self.datagrams = datagrams

    def script(self):
        server_mac = self.arp_resolve(self.server_ip, tha=self.tha)
        for datagram in self.datagrams:
            self.send_udp(server_mac, self.server_ip, 40000, 69, datagram)


def send_tftp(env, *datagrams):
    ap51 = env.start(env.image(images.CeFirmware(["OM2P"]).data))
    dev = env.device(
        RawTftpDevice, DEV_MAC, OM_DEVICE, OM_SERVER, a(""), datagrams=datagrams
    )
    dev.finish(30)
    return ap51


def test_short_datagram(env):
    """A datagram without a complete TFTP header is ignored."""
    ap51 = send_tftp(
        env,
        struct.pack("!H", pk.TFTP_ERROR),
        pk.tftp_request(pk.TFTP_RRQ, "nonexistent.bin"),
    )
    ap51.wait_for(r"asks for 'nonexistent.bin' - file not found")
    assert "TFTP error" not in ap51.output()


def test_error_message(env):
    """The message of every TFTP error is printed, but only as plain text."""
    # the message is not NUL terminated and long enough to need no padding
    msg = b"disk full \x1b[31m, can't write the file"
    ap51 = send_tftp(env, struct.pack("!HH", pk.TFTP_ERROR, 3) + msg)
    ap51.wait_for(r"TFTP error code 3: disk full \[31m, can't write the file\n")
    assert "\x1b" not in ap51.output()


def test_file_name_control_characters(env):
    """An unknown file name is only printed as plain text."""
    ap51 = send_tftp(env, pk.tftp_request(pk.TFTP_RRQ, "x\x1b[31m.bin"))
    ap51.wait_for(r"asks for 'x\[31m.bin' - file not found")
    assert "\x1b" not in ap51.output()
