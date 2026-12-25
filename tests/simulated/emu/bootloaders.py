# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Emulated boot loaders for every flash mode of ap51-flash."""

import hashlib
import re
import struct
import time

from . import packets as pk
from .device import Device, DeviceError, Timeout

# --------------------------------------------------------------------------
# TFTP client mode: U-Boot "flashit" (Open Mesh, Plasma Cloud, Datto)
# --------------------------------------------------------------------------


def parse_fwcfg(data):
    """Return [(tag, {key: value})] like flashit's parse_fwcfg()."""
    sections = []
    for line in data.decode().replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sections.append((line[1:-1], {}))
        elif "=" in line and sections:
            key, value = line.split("=", 1)
            sections[-1][1][key.strip()] = value.strip()
    return sections


class TftpClientDevice(Device):
    """Boot loader that downloads its firmware with TFTP (flashit).

    The model is announced in the target hardware address of the ARP request
    for the server address. With cfg_name set, the device runs U-Boot's
    "flashit <addr> fwupgrade.cfg" and then fetches every file named in it.
    Otherwise it downloads the single file `filename` (MR500, Zyxel).
    """

    name_prefix = "tftpc"

    def __init__(
        self,
        ifname,
        mac,
        ip,
        server_ip,
        tha,
        cfg_name=None,
        filename=None,
        verify_sig=False,
        reboot_arp=True,
        ping=False,
        lose_blocks=(),
        dup_acks=(),
        arp_timeout=10,
        sport=None,
        **kw,
    ):
        super().__init__(ifname, mac, ip, **kw)
        self.server_ip = pk.ip(server_ip)
        self.tha = pk.mac(tha)
        self.cfg_name = cfg_name
        self.filename = filename
        self.verify_sig = verify_sig
        self.reboot_arp = reboot_arp
        self.do_ping = ping
        self.lose_blocks = lose_blocks
        self.dup_acks = dup_acks
        self.arp_timeout = arp_timeout
        self.sport = sport
        self.server_mac = None
        self.received = {}
        self.flash = {}
        self.requests = []

    def get(self, name, **kw):
        self.requests.append(name)
        data = self.tftp_get(
            self.server_mac,
            self.server_ip,
            name,
            lose_blocks=self.lose_blocks,
            dup_acks=self.dup_acks,
            sport=self.sport,
            **kw,
        )
        self.received[name] = data
        return data

    def script(self):
        self.server_mac = self.arp_resolve(
            self.server_ip, tha=self.tha, timeout=self.arp_timeout
        )

        if self.do_ping:
            self.ping(self.server_mac, self.server_ip)

        if self.cfg_name:
            self.flashit()
        else:
            self.flash[self.filename] = self.get(self.filename)

        self.log("writing flash")
        self.sleep(0.3, auto_reply=False)

        if self.reboot_arp:
            # the rebooted device announces itself
            self.log("rebooted")
            self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)

    def flashit(self):
        cfg = self.get(self.cfg_name)
        if self.verify_sig:
            self.get(self.cfg_name + ".sig")

        for tag, values in parse_fwcfg(cfg):
            name = values.get("filename")
            if not name:
                continue

            for _ in range(3):
                data = self.get(name)
                if (
                    "filemd5sum" in values
                    and hashlib.md5(data).hexdigest() != values["filemd5sum"]
                ):
                    self.log(f"{name}: md5sum mismatch")
                    continue
                if (
                    "filesha256sum" in values
                    and hashlib.sha256(data).hexdigest() != values["filesha256sum"]
                ):
                    self.log(f"{name}: sha256sum mismatch")
                    continue
                break
            else:
                raise DeviceError(f"flashit: checksum of {name} failed")

            self.flash[tag] = data


# --------------------------------------------------------------------------
# TFTP server mode: Ubiquiti recovery mode
# --------------------------------------------------------------------------


class UbntTftpServerDevice(Device):
    """Ubiquiti boot loader in TFTP recovery mode at 192.168.1.20.

    It answers ARP requests and accepts a TFTP write request.
    """

    name_prefix = "ubnt"

    def __init__(
        self,
        ifname,
        mac,
        ip="192.168.1.20",
        reboot_arp=True,
        lose_acks=(),
        lose_blocks=(),
        flash_time=10.5,
        early_arp=None,
        reject_image=False,
        rrq_after=None,
        **kw,
    ):
        super().__init__(ifname, mac, ip, **kw)
        self.reboot_arp = reboot_arp
        # ap51-flash only takes an ARP as reboot after 10 s of silence
        self.flash_time = flash_time
        self.early_arp = early_arp
        self.reject_image = reject_image
        # number of the block after which a read request is sent
        self.rrq_after = rrq_after
        self.lose_acks = set(lose_acks)
        self.lose_blocks = set(lose_blocks)
        self.filename = None
        self.mode = None
        self.data = None
        self.client = None
        self.arp_requests = 0

    def _auto_reply(self, frame):
        if (
            frame.is_arp
            and frame.arp_op == pk.ARPOP_REQUEST
            and frame.tpa == self.ip
            and self.answer_arp
        ):
            self.arp_requests += 1
        return super()._auto_reply(frame)

    def script(self):
        # wait for the write request; ARP requests are answered meanwhile
        wrq = None
        deadline = time.monotonic() + 20
        while wrq is None:
            if time.monotonic() > deadline:
                raise Timeout("no TFTP write request")
            frame = self.recv(
                1, lambda f: f.is_udp and f.dport == 69 and f.ip_dst == self.ip
            )
            if frame is None:
                continue
            opcode = struct.unpack("!H", frame.payload[:2])[0]
            if opcode != pk.TFTP_WRQ:
                raise DeviceError(f"unexpected TFTP opcode {opcode}")
            wrq = frame

        _, self.filename, self.mode = pk.tftp_parse_request(wrq.payload)
        self.client = (wrq.src, wrq.ip_src, wrq.sport)
        self.log(
            f"WRQ {self.filename!r} {self.mode} from port {wrq.sport} "
            f"after {self.arp_requests} ARP requests"
        )

        mac, ip, port = self.client
        data = bytearray()
        expected = 1
        last_ack = pk.tftp_ack(0)
        self.send_udp(mac, ip, 69, port, last_ack)

        while True:
            frame = self.recv(
                0.5,
                lambda f: (
                    f.is_udp and f.ip_src == ip and f.sport == port and f.dport == 69
                ),
            )
            if frame is None:
                self.send_udp(mac, ip, 69, port, last_ack)
                continue

            opcode, block, payload = pk.tftp_parse(frame.payload)
            if opcode == pk.TFTP_WRQ:
                # retransmitted WRQ before our ACK 0 arrived
                if expected != 1:
                    raise DeviceError("WRQ during transfer")
                continue
            if opcode != pk.TFTP_DATA:
                raise DeviceError(f"unexpected TFTP opcode {opcode}")
            if len(payload) > 512:
                raise DeviceError("block larger than 512 bytes")

            # the block number on the wire wraps, expected doesn't
            if block == expected & 0xFFFF:
                if expected in self.lose_blocks:
                    self.lose_blocks.discard(expected)
                    self.log(f"losing block {expected}")
                    continue
                data += payload
                expected += 1
                last_ack = pk.tftp_ack(block)
                if block == self.rrq_after:
                    self.log("read request")
                    request = pk.tftp_request(pk.TFTP_RRQ, "flash_update")
                    self.send_udp(mac, ip, 69, port, request)
                if block in self.lose_acks:
                    self.lose_acks.discard(block)
                    self.log(f"losing ACK {block}")
                    continue
                self.send_udp(mac, ip, 69, port, last_ack)
                if len(payload) < 512:
                    break
            elif block == (expected - 1) & 0xFFFF:
                self.send_udp(mac, ip, 69, port, last_ack)
            else:
                raise DeviceError(f"got block {block}, expected {expected}")

        self.data = bytes(data)
        self.log(f"received {len(data)} bytes")

        if self.early_arp is not None:
            # the boot loader is still there and answers a probe
            self.sleep(self.early_arp, auto_reply=False)
            self.log("early ARP")
            self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)

        if self.reject_image:
            # never silent for 10 s, but still there 10 s after the upload
            for _ in range(5):
                self.sleep(3, auto_reply=False)
                self.log("ARP after rejected image")
                self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)
            return

        # writing flash, nothing is answered
        self.answer_arp = False
        self.sleep(self.flash_time, auto_reply=False)

        if self.reboot_arp:
            self.log("rebooted")
            self.answer_arp = True
            self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)


# --------------------------------------------------------------------------
# RedBoot telnet
# --------------------------------------------------------------------------

REDBOOT_PORT = 9000


class RedBootDevice(Device):
    """RedBoot with its telnet console on TCP port 9000."""

    name_prefix = "redboot"

    VERSION_4MB = (
        "\nRedBoot(tm) bootstrap and debug environment [ROMRAM]\n"
        "Non-certified release, version v1.3.0 - built 16:57:58, Aug  7 2006\n"
        "\n"
        "Platform: FON 2100 (IXP4xx)\n"
        "RAM: 0x80000000-0x81000000, [0x80040450-0x80fe1000] available\n"
        "FLASH: 0xa8000000 - 0xa83f0000, 64 blocks of 0x00010000 bytes each.\n"
        "RedBoot> "
    )

    VERSION_8MB = (
        "\nRedBoot(tm) bootstrap and debug environment [ROMRAM]\n"
        "Non-certified release, version V1.02 - built 10:20:29, Jun 11 2006\n"
        "\n"
        "Platform: Meraki Mini (Atheros AR5315)\n"
        "RAM: 0x80000000-0x82000000, [0x80041000-0x81fe1000] available\n"
        "FLASH: 0xa8000000 - 0xa87f0000, 128 blocks of 0x00010000 bytes each.\n"
        "RedBoot> "
    )

    def __init__(
        self,
        ifname,
        mac,
        ip="192.168.1.1",
        flash_8mb=False,
        reboot_arp=True,
        unreachable=None,
        load_args=None,
        **kw,
    ):
        super().__init__(ifname, mac, ip, **kw)
        self.version = self.VERSION_8MB if flash_8mb else self.VERSION_4MB
        self.reboot_arp = reboot_arp
        # name of the file whose load fails without a read request
        self.unreachable = unreachable
        # tftp_get() arguments of every load
        self.load_args = load_args or {}
        self.commands = []
        self.load_addrs = []
        self.loaded = {}
        self.fis = {}
        self.boot_script = []
        self.peer = None
        self.seq = 0x1000
        self.rcv_nxt = None
        self.peer_ip = None
        self.server_ip = None
        self.last_loaded = None
        self.pending = None
        self.editing = False
        self.reset = False

    # --- TCP ------------------------------------------------------------

    def _tcp(self, flags, payload=b"", **kw):
        mac, ip, port = self.peer
        self.send_ip(
            mac,
            ip,
            pk.IPPROTO_TCP,
            pk.tcp(
                self.ip,
                ip,
                REDBOOT_PORT,
                port,
                self.seq,
                self.rcv_nxt or 0,
                flags,
                payload,
                **kw,
            ),
        )

    def write(self, text):
        data = text.encode()
        self._tcp(pk.TCP_ACK | pk.TCP_PSH, data)
        self.seq += len(data)

    def accept(self, timeout=10):
        """Wait for the SYN from ap51-flash, keep announcing ourselves."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            # gratuitous ARP like RedBoot sends when its interface comes up
            self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)
            syn = self.recv(
                0.3,
                lambda f: f.is_tcp and f.dport == REDBOOT_PORT and f.flags & pk.TCP_SYN,
            )
            if syn:
                break
        else:
            raise Timeout("no TCP SYN")

        if syn.flags != pk.TCP_SYN:
            raise DeviceError(f"unexpected SYN flags {syn.flags:#x}")
        if syn.tcp_options[:2] != b"\x02\x04":
            raise DeviceError("SYN without MSS option")
        mss = struct.unpack("!H", syn.tcp_options[2:4])[0]
        if mss != 1460:
            raise DeviceError(f"unexpected MSS {mss}")

        self.peer = (syn.src, syn.ip_src, syn.sport)
        self.peer_ip = syn.ip_src
        self.rcv_nxt = syn.seq + 1
        self.log(f"SYN from {pk.ip_str(syn.ip_src)}:{syn.sport}")
        self._tcp(pk.TCP_SYN | pk.TCP_ACK)
        self.seq += 1

        # final ACK of the handshake; repeated SYNs get the same SYN/ACK
        while True:
            frame = self.recv(2, self._from_peer)
            if frame is None:
                raise Timeout("no ACK for SYN/ACK")
            if frame.flags & pk.TCP_SYN:
                self.seq -= 1
                self._tcp(pk.TCP_SYN | pk.TCP_ACK)
                self.seq += 1
                continue
            if frame.ack != self.seq:
                raise DeviceError("handshake ACK does not ack our SYN")
            break

    def _from_peer(self, frame):
        return (
            frame.is_tcp
            and frame.dport == REDBOOT_PORT
            and frame.ip_src == self.peer[1]
            and frame.sport == self.peer[2]
        )

    def read(self, timeout=5):
        """Return the next data segment from ap51-flash."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frame = self.recv(deadline - time.monotonic(), self._from_peer)
            if frame is None:
                break
            if frame.flags & pk.TCP_SYN:
                continue
            if not frame.flags & pk.TCP_ACK:
                raise DeviceError("segment without ACK flag")
            if not frame.payload:
                continue
            if frame.seq != self.rcv_nxt:
                raise DeviceError(
                    f"unexpected seq {frame.seq}, expected {self.rcv_nxt}"
                )
            if frame.ack != self.seq:
                raise DeviceError(f"segment acks {frame.ack}, sent up to {self.seq}")
            self.rcv_nxt += len(frame.payload)
            return frame.payload.decode()
        raise Timeout("no data from ap51-flash")

    # --- RedBoot CLI ----------------------------------------------------

    def abort_boot_script(self):
        self.write("== Executing boot script in 5.000 seconds - enter ^C to abort\n")
        if self.read() != "\x03":
            raise DeviceError("expected ^C")

    def script(self):
        self.accept()

        self.abort_boot_script()
        self.write("^C\nRedBoot> ")

        while not self.reset:
            cmd = self.read()
            self.commands.append(cmd)
            self.log(f"command {cmd!r}")
            self.execute(cmd)

        self.sleep(0.5, auto_reply=False)
        if self.reboot_arp:
            self.log("rebooted")
            self.send_arp(pk.ARPOP_REQUEST, self.ip, spa=self.ip)

    def execute(self, cmd):
        if cmd == "version\n":
            self.write(self.version)
            return

        m = re.fullmatch(r"ip_addr -l (\S+)/8 -h (\S+)\n", cmd)
        if m:
            if m.group(1) != pk.ip_str(self.ip):
                raise DeviceError(f"wrong local IP {m.group(1)}")
            self.server_ip = pk.ip(m.group(2))
            if self.server_ip != self.peer_ip:
                raise DeviceError(f"wrong server IP {m.group(2)}")
            self.write(
                f"IP: {m.group(1)}/255.0.0.0, Gateway: 0.0.0.0\n"
                f"Default server: {m.group(2)}\nRedBoot> "
            )
            return

        m = re.fullmatch(r"load -r -b (\S+) -m tftp (\S+)\n", cmd)
        if m:
            self.load_addrs.append(m.group(1))
            name = m.group(2)
            if name == self.unreachable:
                self.write(
                    f"Unable to reach host {pk.ip_str(self.server_ip)}\nRedBoot> "
                )
                return
            try:
                data = self.tftp_get(
                    self.peer[0], self.server_ip, name, options={}, **self.load_args
                )
            except Timeout:
                self.write(f"Can't load '{name}': operation timed out\nRedBoot> ")
                return
            self.loaded[name] = data
            self.last_loaded = data
            self.write(
                f"Raw file loaded 0x80041000-0x{0x80041000 + len(data) - 1:08x}"
                ", assumed entry at 0x80041000\nRedBoot> "
            )
            return

        if cmd == "fis init\n":
            self.write(
                "About to initialize [format] FLASH image system - continue (y/n)? "
            )
            self.pending = "fis init"
            return

        if cmd == "y\n" and self.pending:
            pending, self.pending = self.pending, None
            if pending == "fis init":
                self.fis = {}
                self.write(
                    "*** Initialize FLASH Image System\n"
                    "... Erase from 0xa83e0000-0xa83f0000: .\n"
                    "RedBoot> "
                )
            elif pending == "fconfig":
                self.write(
                    "... Erase from 0xa83e0000-0xa83f0000: .\n"
                    "... Program from 0x80ff0000-0x81000000 at "
                    "0xa83e0000: .\nRedBoot> "
                )
            return

        m = re.fullmatch(r"fis create (.*) (\S+)\n", cmd)
        if m:
            self.fis[m.group(2)] = (m.group(1), self.last_loaded)
            self.write(
                "... Erase from 0xa8030000-0xa8100000: .....\n"
                "... Program from 0x80041000-0x80100000 at "
                "0xa8030000: .....\nRedBoot> "
            )
            return

        if cmd == "fconfig -d boot_script_data\n":
            self.boot_script = []
            self.editing = True
            self.write(
                "boot_script_data: \nEnter script, terminate with empty line\n>> "
            )
            return

        if self.editing:
            for line in cmd.split("\n")[:-1]:
                if line == "":
                    self.editing = False
                    break
                self.boot_script.append(line)
            if self.editing:
                self.write(">> ")
            else:
                self.pending = "fconfig"
                self.write(
                    "Update RedBoot non-volatile configuration - continue (y/n)? "
                )
            return

        if cmd == "reset\n":
            self.reset = True
            return

        raise DeviceError(f"unknown command {cmd!r}")


# --------------------------------------------------------------------------
# Netconsole: Alfa Network AP121F
# --------------------------------------------------------------------------

NETCONSOLE_PORT = 6666
AP121F_MAC = "00:03:7f:09:0b:ad"


class NetconsoleDevice(Device):
    """AP121F U-Boot with netconsole at 192.168.1.1 -> 192.168.1.2."""

    name_prefix = "netconsole"

    def __init__(
        self,
        ifname,
        mac=AP121F_MAC,
        ip="192.168.1.1",
        server_ip="192.168.1.2",
        filename="firmware.bin",
        arp_timeout=10,
        arp_after_upload=False,
        **kw,
    ):
        super().__init__(ifname, mac, ip, **kw)
        self.arp_timeout = arp_timeout
        self.arp_after_upload = arp_after_upload
        self.server_ip = pk.ip(server_ip)
        self.filename = filename
        self.commands = []
        self.data = None

    def console(self, text):
        self.send_udp(
            self.server_mac,
            self.server_ip,
            NETCONSOLE_PORT,
            NETCONSOLE_PORT,
            text.encode(),
        )

    def script(self):
        self.server_mac = self.arp_resolve(self.server_ip, timeout=self.arp_timeout)

        # U-Boot prints its prompt until somebody types a command
        deadline = time.monotonic() + 10
        while True:
            if time.monotonic() > deadline:
                raise Timeout("no netconsole command")
            self.console("u-boot> ")
            frame = self.recv(0.5, lambda f: f.is_udp and f.dport == NETCONSOLE_PORT)
            if frame:
                break

        if frame.sport != NETCONSOLE_PORT:
            raise DeviceError(f"netconsole from port {frame.sport}")
        cmd = frame.payload.decode()
        self.commands.append(cmd)
        self.log(f"command {cmd!r}")
        if cmd != "run fw_upg; reset\n":
            raise DeviceError(f"unexpected command {cmd!r}")

        self.console(
            "Using eth0 device\nTFTP from server 192.168.1.2; "
            "our IP address is 192.168.1.1\n"
        )
        self.data = self.tftp_get(self.server_mac, self.server_ip, self.filename)
        if self.arp_after_upload:
            # new U-Boot versions do this whenever the environment changes, the
            # download sets $filesize
            self.server_mac = self.arp_resolve(self.server_ip)
        self.console("Erasing flash...\n")
        self.sleep(0.2)
        self.console("DONE!\n")
        self.console("resetting ...\n")
