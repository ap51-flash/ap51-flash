# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Base class for emulated boot loaders."""

import random
import socket
import threading
import time

from . import packets as pk

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4


class DeviceError(Exception):
    pass


class Timeout(DeviceError):
    pass


class Link:
    """Raw AF_PACKET socket on one end of the veth pair."""

    def __init__(self, ifname):
        self.sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
        )
        self.sock.bind((ifname, ETH_P_ALL))

    def send(self, frame):
        # pad to the ethernet minimum like a real NIC
        if len(frame) < 60:
            frame += b"\0" * (60 - len(frame))
        self.sock.send(frame)

    def recv(self, timeout):
        """Return the next incoming frame or None after timeout seconds."""
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                raw, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                return None
            if addr[2] == PACKET_OUTGOING:
                continue
            return raw

    def close(self):
        self.sock.close()


class Device(threading.Thread):
    """An emulated device with its own MAC/IP behind the veth link.

    Subclasses implement script(), written as a straight sequence of what the
    boot loader does. Every frame for this device is checked by the packet
    parser; a malformed frame from ap51-flash fails the test.
    """

    name_prefix = "device"

    def __init__(self, ifname, mac, ip, log=None):
        super().__init__(daemon=True)
        self.name = f"{self.name_prefix}-{pk.mac_str(pk.mac(mac))}"
        self.ifname = ifname
        self.mac = pk.mac(mac)
        self.ip = pk.ip(ip)
        self.link = Link(ifname)
        self.error = None
        self.done = threading.Event()
        self.stopping = threading.Event()
        self.answer_arp = True
        self.answer_ping = True
        self.log_lines = []
        self._log = log
        self.rand = random.Random(hash(self.mac))

    # --- life cycle -----------------------------------------------------

    def run(self):
        try:
            self.script()
        except Exception as e:  # noqa: BLE001 - reported to the test
            self.error = e
            self.log(f"error: {e!r}")
        finally:
            self.done.set()

    def stop(self):
        self.stopping.set()

    def finish(self, timeout):
        """Wait for the device script and re-raise its error."""
        if not self.done.wait(timeout):
            self.stop()
            raise Timeout(
                f"{self.name}: script did not finish within "
                f"{timeout}s\n" + "\n".join(self.log_lines[-30:])
            )
        if self.error:
            raise DeviceError(
                f"{self.name}: {self.error}\n" + "\n".join(self.log_lines[-30:])
            ) from self.error

    def close(self):
        self.stop()
        self.join(5)
        self.link.close()

    def log(self, msg):
        line = f"{time.monotonic():.3f} {self.name}: {msg}"
        self.log_lines.append(line)
        if self._log:
            self._log(line)

    def script(self):
        raise NotImplementedError

    # --- frame I/O ------------------------------------------------------

    def send(self, frame):
        self.link.send(frame)

    def send_ip(self, dst_mac, dst_ip, proto, payload):
        self.send(
            pk.eth(
                dst_mac, self.mac, pk.ETH_P_IP, pk.ipv4(self.ip, dst_ip, proto, payload)
            )
        )

    def send_udp(self, dst_mac, dst_ip, sport, dport, payload):
        self.send_ip(
            dst_mac,
            dst_ip,
            pk.IPPROTO_UDP,
            pk.udp(self.ip, dst_ip, sport, dport, payload),
        )

    def send_arp(self, op, tpa, tha=pk.ZERO_MAC, spa=None, eth_dst=None):
        self.send(pk.arp_frame(op, self.mac, spa or self.ip, tha, tpa, eth_dst=eth_dst))

    def _mine(self, frame):
        if frame.dst == self.mac:
            return True
        return frame.dst == pk.BCAST_MAC and frame.is_arp

    def _auto_reply(self, frame):
        """Things the device's network stack does on its own."""
        if (
            frame.is_arp
            and frame.arp_op == pk.ARPOP_REQUEST
            and frame.tpa == self.ip
            and frame.spa != self.ip
            and self.answer_arp
        ):
            self.send(
                pk.arp_frame(pk.ARPOP_REPLY, self.mac, self.ip, frame.sha, frame.spa)
            )
            return True
        if (
            frame.is_icmp
            and frame.icmp_type == 8
            and frame.ip_dst == self.ip
            and self.answer_ping
        ):
            self.send_ip(
                frame.src,
                frame.ip_src,
                pk.IPPROTO_ICMP,
                pk.icmp_echo(frame.icmp_id, frame.icmp_seq, frame.payload, reply=True),
            )
            return True
        return False

    def recv(self, timeout, match=None, auto_reply=True):
        """Return the next frame for this device that satisfies match.

        Other frames are dropped. Returns None on timeout.
        """
        deadline = time.monotonic() + timeout
        while not self.stopping.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            raw = self.link.recv(min(remaining, 0.1))
            if raw is None:
                continue
            frame = pk.parse(raw)
            if not self._mine(frame):
                continue
            if auto_reply and self._auto_reply(frame):
                continue
            if match is None or match(frame):
                return frame
        raise DeviceError("stopped")

    def sleep(self, seconds, auto_reply=True):
        """Wait, but keep the device's network stack alive."""
        self.recv(seconds, match=lambda f: False, auto_reply=auto_reply)

    # --- protocol helpers -----------------------------------------------

    def arp_resolve(self, tpa, tha=pk.ZERO_MAC, interval=0.2, timeout=10):
        """Send ARP requests for tpa until a reply arrives.

        tha is the target hardware address, which several boot loaders
        abuse to announce their model.
        """
        tpa = pk.ip(tpa)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.send_arp(pk.ARPOP_REQUEST, tpa, tha=tha)
            frame = self.recv(
                interval,
                lambda f: f.is_arp and f.arp_op == pk.ARPOP_REPLY and f.spa == tpa,
            )
            if frame:
                if frame.tha != self.mac or frame.tpa != self.ip:
                    raise DeviceError(f"bad ARP reply {frame}")
                if frame.sha != frame.src:
                    raise DeviceError("ARP sha does not match eth source")
                self.log(f"{pk.ip_str(tpa)} is at {pk.mac_str(frame.sha)}")
                return frame.sha
        raise Timeout(f"no ARP reply for {pk.ip_str(tpa)}")

    def ping(self, dst_mac, dst_ip, count=3, timeout=2):
        for seq in range(1, count + 1):
            payload = bytes(self.rand.randrange(256) for _ in range(56))
            ident = 0x1234
            self.send_ip(
                dst_mac, dst_ip, pk.IPPROTO_ICMP, pk.icmp_echo(ident, seq, payload)
            )
            frame = self.recv(timeout, lambda f: f.is_icmp and f.icmp_type == 0)
            if frame is None:
                raise Timeout(f"no ICMP echo reply for seq {seq}")
            if (frame.icmp_id, frame.icmp_seq) != (ident, seq):
                raise DeviceError("ICMP echo reply id/seq mismatch")
            if frame.payload != payload:
                raise DeviceError("ICMP echo reply payload mismatch")
            if frame.ip_src != pk.ip(dst_ip):
                raise DeviceError("ICMP echo reply from wrong address")

    def tftp_get(
        self,
        server_mac,
        server_ip,
        filename,
        timeout=0.5,
        retries=8,
        lose_blocks=(),
        dup_acks=(),
        lose_from=None,
        lose_final_ack=False,
        options=None,
        sport=None,
    ):
        """Download a file like the U-Boot/RedBoot TFTP client.

        lose_blocks: block numbers whose first copy is dropped, so the
                     client times out and repeats its previous ACK.
        dup_acks:    block numbers whose ACK is sent again, once per
                     occurrence in the list.
        lose_from:   every copy of this block and of all later ones is
                     dropped.
        lose_final_ack: the ACK of the final block is not sent.
        """
        server_ip = pk.ip(server_ip)
        if sport is None:
            sport = self.rand.randrange(1024, 65535)
        if options is None:
            options = {"timeout": 5, "blksize": 1468}
        request = pk.tftp_request(pk.TFTP_RRQ, filename, options=options)
        last_sent = request
        lose = set(lose_blocks)
        data = bytearray()
        expected = 1
        tries = 0

        self.log(f"tftp get {filename} from port {sport}")
        self.send_udp(server_mac, server_ip, sport, 69, request)

        while True:
            frame = self.recv(
                timeout,
                lambda f: f.is_udp and f.ip_src == server_ip and f.dport == sport,
            )
            if frame is None:
                tries += 1
                if tries > retries:
                    raise Timeout(
                        f"tftp {filename}: timeout waiting for block {expected}"
                    )
                self.send_udp(server_mac, server_ip, sport, 69, last_sent)
                continue

            if frame.src != server_mac:
                raise DeviceError("tftp: data from unexpected MAC")
            if frame.sport != 69:
                raise DeviceError(f"tftp: data from port {frame.sport}")

            opcode, block, payload = pk.tftp_parse(frame.payload)
            if opcode == pk.TFTP_ERROR:
                raise DeviceError(f"tftp {filename}: error {block}: {payload!r}")
            if opcode != pk.TFTP_DATA:
                raise DeviceError(f"tftp: unexpected opcode {opcode}")
            if len(payload) > 512:
                raise DeviceError("tftp: block larger than 512 bytes")

            if lose_from is not None and expected >= lose_from:
                continue

            if block == (expected & 0xFFFF):
                if block in lose:
                    lose.discard(block)
                    self.log(f"tftp: dropping block {block}")
                    continue
                tries = 0
                data += payload
                last_sent = pk.tftp_ack(block)
                if lose_final_ack and len(payload) < 512:
                    self.log(f"tftp: losing final ACK {block}")
                    break
                self.send_udp(server_mac, server_ip, sport, 69, last_sent)
                for _ in range(list(dup_acks).count(block)):
                    self.send_udp(server_mac, server_ip, sport, 69, last_sent)
                expected += 1
                if len(payload) < 512:
                    break
            elif block == ((expected - 1) & 0xFFFF):
                # U-Boot ignores a repeated block and relies on its timeout
                # to repeat the ACK
                continue
            else:
                raise DeviceError(
                    f"tftp {filename}: got block {block}, expected {expected}"
                )

        self.log(f"tftp get {filename}: {len(data)} bytes, {expected - 1} blocks")
        return bytes(data)
