# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""ap51-flash and a boot loader in QEMU, connected over a tap device."""

import subprocess
import time

import pytest

from harness.ap51 import Ap51Error, Ap51Flash
from harness.netns import ip

TAP = "ap51-tap"


class Bench:
    def __init__(self, ap51_binary, boot_loader, rundir, timeout):
        self.ap51_binary = ap51_binary
        self.boot_loader = boot_loader  # directory with the build
        self.rundir = rundir
        self.timeout = timeout
        self.console_path = rundir / "console.log"
        self.ap51 = None
        self.qemu = None

        ip("tuntap", "add", "dev", TAP, "mode", "tap")
        ip("link", "set", "dev", TAP, "addrgenmode", "none")
        ip("link", "set", "dev", TAP, "up")

    def start(self, image, qemu_cmd, nic, mac):
        """Start ap51-flash with the image, then QEMU with the network card"""
        image_path = self.rundir / "image.bin"
        image_path.write_bytes(image)
        self.ap51 = Ap51Flash(
            self.ap51_binary, [TAP, image_path], self.rundir / "ap51-flash.log"
        )
        cmd = [
            *qemu_cmd,
            *("-nodefaults", "-display", "none", "-monitor", "none"),
            *("-serial", f"file:{self.console_path}"),
            "-nic",
            (f"tap,id=net0,ifname={TAP},script=no,downscript=no,model={nic},mac={mac}"),
            # no need for the PXE boot ROM
            *("-global", f"{nic}.romfile="),
            "-object",
            f"filter-dump,id=dump,netdev=net0,file={self.rundir / 'net.pcap'}",
        ]
        self.qemu = subprocess.Popen([str(c) for c in cmd], stdin=subprocess.DEVNULL)

    def console(self):
        if not self.console_path.exists():
            return ""
        return self.console_path.read_text(errors="replace")

    def wait_ap51(self, pattern):
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                self.ap51.wait_for(pattern, timeout=0.5)
                return
            except Ap51Error:
                if self.ap51.proc.poll() is not None or time.monotonic() > deadline:
                    raise
            # 0 after a poweroff
            if self.qemu.poll():
                pytest.fail(f"QEMU failed with exit code {self.qemu.returncode}")

    def wait_poweroff(self):
        try:
            self.qemu.wait(self.timeout)
        except subprocess.TimeoutExpired:
            pytest.fail(f"QEMU did not power off within {self.timeout}s")
        assert self.qemu.returncode == 0

    def wait_no_image(self, desc):
        self.wait_ap51(rf"is of type '{desc}' that we have no image for")
        # nothing must follow
        time.sleep(2)

    def stop_qemu(self):
        if self.qemu and self.qemu.poll() is None:
            self.qemu.kill()
            self.qemu.wait()

    def close(self):
        """Stop everything, return the problems of ap51-flash"""
        problems = []
        try:
            self.stop_qemu()
            if self.ap51:
                code = self.ap51.stop()
                if code != 0:
                    problems.append(f"ap51-flash exit code {code}")
                problems += self.ap51.sanitizer_errors()
        finally:
            ip("link", "del", TAP)
        return problems
