# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness import images
from harness.ap51 import Ap51Flash
from harness.netns import VethPair, enter_private_netns

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ["*.c", "*.h", "Makefile", "embed_image.mk"]


def pytest_configure(config):
    # done before pytest or the tests start any thread
    try:
        enter_private_netns()
    except (OSError, subprocess.CalledProcessError) as e:
        raise pytest.UsageError(
            f"cannot create a private network namespace: {e}\n"
            "Run as root or allow unprivileged user namespaces "
            "(kernel.unprivileged_userns_clone=1, "
            "kernel.apparmor_restrict_unprivileged_userns=0)."
        )


def _make(srcdir, *args):
    cmd = ["make", "-C", str(srcdir), f"-j{os.cpu_count() or 1}", *args]
    if os.environ.get("CC"):
        cmd.append(f"CC={os.environ['CC']}")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


@pytest.fixture(scope="session")
def ap51_binary():
    """The binary under test: $AP51_FLASH or a fresh build of ./ap51-flash."""
    path = os.environ.get("AP51_FLASH")
    if path:
        path = Path(path).resolve()
        if not path.exists():
            pytest.fail(f"AP51_FLASH={path} does not exist")
        return path

    # always run make: a binary left over from another checkout would
    # otherwise be tested instead of the current sources
    _make(ROOT)
    return ROOT / "ap51-flash"


class EmbeddedImages:
    """The images compiled into the embedded build."""

    def __init__(self):
        self.ce = images.CeFirmware(
            ["OM2P"], kernel_size=30000, rootfs_size=40000, seed="embedded"
        )
        self.kernel = images.payload(70000, "embedded-ci-kernel")
        self.rootfs = images.payload(90000, "embedded-ci-rootfs")
        self.ci = images.ci_image(self.kernel, self.rootfs)
        self.ubnt = images.ubnt_image(100000, seed="embedded")
        self.uboot = images.uboot_image(50000, seed="embedded")
        self.zyxel = images.zyxel_image(
            images.payload(20000, "embedded-zyxel-kernel"),
            images.payload(30000, "embedded-zyxel-rootfs"),
        )

    def files(self):
        return {
            "CE": self.ce.data,
            "CI": self.ci,
            "UBNT": self.ubnt,
            "UBOOT": self.uboot,
            "ZYXEL": self.zyxel,
        }


@pytest.fixture(scope="session")
def embedded(tmp_path_factory):
    """ap51-flash built with one embedded image of every type."""
    if os.environ.get("AP51_FLASH_SKIP_EMBEDDED"):
        pytest.skip("AP51_FLASH_SKIP_EMBEDDED is set")

    build = tmp_path_factory.mktemp("embedded-build")
    for pattern in SOURCES:
        for src in ROOT.glob(pattern):
            shutil.copy(src, build)

    imgs = EmbeddedImages()
    args = []
    for kind, data in imgs.files().items():
        # the Makefile derives the object symbol name from the path, so keep
        # it a plain relative file name
        name = f"img-{kind.lower()}.bin"
        (build / name).write_bytes(data)
        args.append(f"EMBED_{kind}={name}")

    _make(build, *args, "DESC=test-images")
    imgs.binary = build / "ap51-flash"
    return imgs


class Env:
    """One isolated link with ap51-flash on one end and devices on the other."""

    def __init__(self, binary, tmp_path):
        self.binary = binary
        self.tmp_path = tmp_path
        self.link = VethPair()
        self.ap51 = None
        self.devices = []
        self.expect_exit_code = 0

    def image(self, data, name="image.bin"):
        path = self.tmp_path / name
        path.write_bytes(data)
        return path

    def start(self, *images, args=(), binary=None):
        self.ap51 = Ap51Flash(
            binary or self.binary,
            [*args, self.link.host, *images],
            self.tmp_path / "ap51-flash.log",
        )
        # let it open its socket before the devices start talking
        time.sleep(0.2)
        if self.ap51.proc.poll() is not None:
            pytest.fail("ap51-flash exited early:\n" + self.ap51.output())
        return self.ap51

    def device(self, cls, *args, start=True, **kw):
        dev = cls(self.link.dev, *args, **kw)
        self.devices.append(dev)
        if start:
            dev.start()
        return dev

    def close(self):
        for dev in self.devices:
            dev.close()

        problems = []
        if self.ap51:
            code = self.ap51.stop()
            if code != self.expect_exit_code:
                problems.append(f"ap51-flash exit code {code}")
            problems += self.ap51.sanitizer_errors()
        self.link.delete()
        return problems

    def logs(self):
        text = ""
        if self.ap51:
            text += "---- ap51-flash ----\n" + self.ap51.output()
        for dev in self.devices:
            text += f"---- {dev.name} ----\n" + "\n".join(dev.log_lines) + "\n"
        return text


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)


@pytest.fixture
def env(request, ap51_binary, tmp_path):
    e = Env(ap51_binary, tmp_path)
    yield e
    problems = e.close()
    failed = getattr(request.node, "rep_call", None)
    if (failed and failed.failed) or problems:
        print(e.logs())
    if problems:
        pytest.fail("; ".join(problems))
