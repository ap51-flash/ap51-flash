# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""RedBoot mode: ap51-flash drives the RedBoot telnet console."""

import pytest

from emu import packets as pk
from emu.bootloaders import RedBootDevice
from harness import images

DEV_MAC = "02:00:00:00:20:01"


def ci_firmware(kernel_size=70000, rootfs_size=150000, seed=1):
    kernel = images.payload(kernel_size, f"ci-kernel-{seed}")
    rootfs = images.payload(rootfs_size, f"ci-rootfs-{seed}")
    return kernel, rootfs, images.ci_image(kernel, rootfs)


def expected_commands(dev_ip, ap51_ip, kernel_size, flash_8mb):
    if flash_8mb:
        buf, flash_addr, flash_size = "0x80041000", 0xA8030000, 0x7A0000
    else:
        buf, flash_addr, flash_size = "%{FREEMEMLO}", 0xBFC30000, 0x3A0000
    kernel_fsize = images.round_up(kernel_size)
    return [
        "version\n",
        f"ip_addr -l {dev_ip}/8 -h {ap51_ip}\n",
        f"load -r -b {buf} -m tftp kernel\n",
        "fis init\n",
        "y\n",
        "fis create -e 0x80041000 -r 0x80041000 vmlinux.bin.l7\n",
        f"load -r -b {buf} -m tftp rootfs\n",
        (
            f"fis create -f 0x{flash_addr + kernel_fsize:08x} "
            f"-l 0x{flash_size - kernel_fsize:08x} rootfs\n"
        ),
        "fconfig -d boot_script_data\n",
        "fis load -l vmlinux.bin.l7\n",
        "exec\n\n",
        "y\n",
        "reset\n",
    ]


@pytest.mark.parametrize("flash_8mb", [False, True], ids=["4MB", "8MB"])
@pytest.mark.parametrize(
    "dev_ip,ap51_ip",
    [
        ("192.168.1.1", "192.168.1.20"),
        ("192.168.1.20", "192.168.1.1"),
        ("10.0.0.5", "10.0.0.20"),
    ],
)
def test_redboot(env, flash_8mb, dev_ip, ap51_ip):
    kernel, rootfs, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(RedBootDevice, DEV_MAC, dev_ip, flash_8mb=flash_8mb)
    dev.finish(40)

    assert dev.commands == expected_commands(dev_ip, ap51_ip, len(kernel), flash_8mb)
    # kernel and rootfs are padded to full flash pages
    assert dev.loaded["kernel"] == images.pad(kernel, images.round_up(len(kernel)))
    assert dev.loaded["rootfs"] == images.pad(rootfs, images.round_up(len(rootfs)))
    assert dev.fis["vmlinux.bin.l7"][1] == dev.loaded["kernel"]
    assert dev.fis["rootfs"][1] == dev.loaded["rootfs"]
    assert dev.boot_script == ["fis load -l vmlinux.bin.l7", "exec"]

    ap51.wait_for(r"device type 'redboot' detected")
    for step in (
        "setting IP address",
        "initializing partitions",
        "flashing kernel",
        "flashing rootfs",
        "setting boot_script_data",
    ):
        ap51.wait_for(rf"redboot: {step} \.\.\.")
    ap51.wait_for(rf"\[{DEV_MAC}\]: redboot: flash complete")


def test_redboot_too_large(env):
    """The image does not fit into the 4 MiB layout; nothing is flashed."""
    _, _, img = ci_firmware(kernel_size=0x100000, rootfs_size=0x2B0000)
    ap51 = env.start(env.image(img))
    dev = env.device(RedBootDevice, DEV_MAC)
    ap51.wait_for(r"image size .* exceeds device capacity: 0x003a0000")
    with pytest.raises(Exception, match="no data from ap51-flash"):
        dev.finish(30)
    assert dev.commands == ["version\n"]
    assert not dev.loaded


def test_redboot_closes_image(env):
    """The image doesn't stay open after the flash."""
    _, _, img = ci_firmware()
    path = env.image(img)
    ap51 = env.start(path)
    dev = env.device(RedBootDevice, DEV_MAC)
    dev.finish(40)
    ap51.wait_for(r"redboot: flash complete")
    assert ap51.count_open(path) == 0


def check_load_failed(dev, name):
    """The load of the file was the last command, nothing follows it."""
    with pytest.raises(Exception, match="no data from ap51-flash"):
        dev.finish(40)
    assert dev.commands[-1] == f"load -r -b %{{FREEMEMLO}} -m tftp {name}\n"
    assert dev.commands.count(dev.commands[-1]) == 1


def test_redboot_image_removed(env):
    """Nothing is flashed when the image can't be opened anymore."""
    _, _, img = ci_firmware()
    path = env.image(img)
    ap51 = env.start(path)
    path.unlink()
    dev = env.device(RedBootDevice, DEV_MAC)
    check_load_failed(dev, "kernel")
    assert not dev.fis
    ap51.wait_for(r"Error transferring kernel")


class RepeatedLoadError(RedBootDevice):
    """Retransmits the error message of a failed load."""

    def write(self, text):
        super().write(text)
        if text.startswith("Can't load"):
            self.seq -= len(text)
            super().write(text)


def test_redboot_acked_command_not_resent(env):
    """A retransmission doesn't resend a command that was already acked."""
    _, _, img = ci_firmware()
    path = env.image(img)
    env.start(path)
    path.unlink()  # let the load fail
    dev = env.device(RepeatedLoadError, DEV_MAC)
    check_load_failed(dev, "kernel")


def test_redboot_unreachable_kernel(env):
    """Nothing is flashed when RedBoot never requested the kernel."""
    _, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(RedBootDevice, DEV_MAC, unreachable="kernel")
    check_load_failed(dev, "kernel")
    assert not dev.fis
    ap51.wait_for(r"Error transferring kernel")


class SplitOutput(RedBootDevice):
    """Splits the output of ip_addr into two segments.

    ap51-flash sends its next command after the first one.
    """

    next_cmd = None

    def write(self, text):
        if not text.startswith("IP: "):
            super().write(text)
            return
        first, second = text.split("\n", 1)
        super().write(first)
        self.next_cmd = super().read()
        super().write("\n" + second)

    def read(self, timeout=5):
        cmd, self.next_cmd = self.next_cmd, None
        return cmd or super().read(timeout)


def test_redboot_split_output(env):
    """The rest of the previous output is not the result of the load."""
    kernel, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(SplitOutput, DEV_MAC)
    dev.finish(40)
    assert dev.commands == expected_commands(
        "192.168.1.1", "192.168.1.20", len(kernel), False
    )
    ap51.wait_for(r"redboot: flash complete")


def test_redboot_unreachable_rootfs(env):
    """The rootfs is not flashed when RedBoot never requested it."""
    _, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(RedBootDevice, DEV_MAC, unreachable="rootfs")
    check_load_failed(dev, "rootfs")
    assert list(dev.fis) == ["vmlinux.bin.l7"]
    ap51.wait_for(r"Error transferring rootfs")


@pytest.mark.parametrize("block", [256, 257], ids=["last-full", "final-empty"])
def test_redboot_lost_final_block(env, block):
    """A file is not flashed when its end never reached RedBoot."""
    # the kernel is padded to 256 blocks and followed by an empty one
    _, _, img = ci_firmware(kernel_size=0x20000)
    ap51 = env.start(env.image(img))
    dev = env.device(RedBootDevice, DEV_MAC, load_args={"lose_from": block})
    check_load_failed(dev, "kernel")
    assert not dev.fis
    ap51.wait_for(r"Error transferring kernel")


def test_redboot_lost_final_ack(env):
    """RedBoot got the whole file, only its final ACK is lost."""
    kernel, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(RedBootDevice, DEV_MAC, load_args={"lose_final_ack": True})
    dev.finish(40)
    assert dev.commands == expected_commands(
        "192.168.1.1", "192.168.1.20", len(kernel), False
    )
    ap51.wait_for(r"redboot: flash complete")


def test_redboot_concurrent(env):
    """Two RedBoot devices at the same time."""
    _, rootfs, img = ci_firmware()
    ap51 = env.start(env.image(img))
    devs = [
        env.device(RedBootDevice, f"02:00:00:00:20:{i:02x}", f"192.168.1.{30 + i}")
        for i in range(2)
    ]
    for dev in devs:
        dev.finish(40)
        assert dev.loaded["rootfs"].startswith(rootfs)
    ap51.wait_for(r"redboot: flash complete", count=2)


class BogusDataOffset(RedBootDevice):
    """Sends a TCP header that claims to be longer than the segment."""

    def execute(self, cmd):
        if cmd == "version\n":
            self._tcp(pk.TCP_ACK, doff=15)
        super().execute(cmd)


def test_redboot_bogus_data_offset(env):
    """A segment with a bogus data offset doesn't break the session."""
    kernel, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(BogusDataOffset, DEV_MAC)
    dev.finish(40)
    assert dev.commands == expected_commands(
        "192.168.1.1", "192.168.1.20", len(kernel), False
    )
    ap51.wait_for(r"redboot: flash complete")


class TcpTimestamps(RedBootDevice):
    """Sends its output with the TCP timestamp option."""

    def _tcp(self, flags, payload=b"", **kw):
        if payload:
            # NOP, NOP, timestamp
            kw["options"] = bytes.fromhex("0101080a0000000100000000")
        super()._tcp(flags, payload, **kw)


def test_redboot_tcp_options(env):
    """TCP options are not taken as telnet text.

    Otherwise, the 8 MiB flash is not found in the version output.
    """
    kernel, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(TcpTimestamps, DEV_MAC, flash_8mb=True)
    dev.finish(40)
    assert dev.commands == expected_commands(
        "192.168.1.1", "192.168.1.20", len(kernel), True
    )
    ap51.wait_for(r"redboot: flash complete")


class EarlySynAck(RedBootDevice):
    """Still retransmits the SYN+ACK for a previous run of ap51-flash."""

    def script(self):
        self.peer = (pk.mac("00:ba:be:ca:ff:00"), pk.ip("192.168.1.20"), 13337)
        self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)
        self._tcp(pk.TCP_SYN | pk.TCP_ACK)
        super().script()


def test_redboot_early_syn_ack(env):
    """A SYN+ACK before the SYN of ap51-flash is ignored."""
    _, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(EarlySynAck, DEV_MAC)
    dev.finish(40)
    ap51.wait_for(r"redboot: flash complete")


class LostCtrlC(RedBootDevice):
    """Doesn't get the first CTRL + C and retransmits its banner."""

    def abort_boot_script(self):
        seq, rcv_nxt = self.seq, self.rcv_nxt
        super().abort_boot_script()
        self.seq, self.rcv_nxt = seq, rcv_nxt
        super().abort_boot_script()


def test_redboot_lost_ctrl_c(env):
    """A retransmitted banner is answered with CTRL + C again."""
    kernel, _, img = ci_firmware()
    ap51 = env.start(env.image(img))
    dev = env.device(LostCtrlC, DEV_MAC)
    dev.finish(40)
    assert dev.commands == expected_commands(
        "192.168.1.1", "192.168.1.20", len(kernel), False
    )
    ap51.wait_for(r"redboot: flash complete")
