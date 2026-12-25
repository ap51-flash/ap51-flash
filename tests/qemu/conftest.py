# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>

import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bench import Bench
from bootloader import HERE, BuildError
from harness.netns import enter_private_netns
from uboot import UBOOT_VERSION

ROOT = HERE.parents[1]

# U-Boot has its own pytest files
collect_ignore = ["work"]

boot_loaders = pytest.StashKey()


def pytest_addoption(parser):
    group = parser.getgroup("QEMU")
    group.addoption(
        "--build-only", action="store_true", help="build the boot loaders, run no test"
    )
    group.addoption(
        "--workdir",
        type=Path,
        default=HERE / "work",
        help="downloads, builds and logs (default: %(default)s)",
    )
    group.addoption(
        "--uboot-version",
        default=UBOOT_VERSION,
        help="U-Boot tag or 'latest' (default: %(default)s)",
    )
    group.addoption(
        "--qemu-timeout",
        type=int,
        default=120,
        help="time limit of each step in seconds (default: %(default)s)",
    )


def pytest_configure(config):
    # the fixtures must stop QEMU and ap51-flash
    signal.signal(signal.SIGTERM, lambda *_: pytest.exit("SIGTERM", returncode=143))


@pytest.hookimpl(tryfirst=True)
def pytest_runtestloop(session):
    config = session.config
    if config.option.collectonly or session.testsfailed:
        return None

    config.option.workdir = config.option.workdir.resolve()
    config.option.workdir.mkdir(parents=True, exist_ok=True)

    # The private network namespace has no internet access. Download and build
    # everything before entering it.
    capture = config.pluginmanager.getplugin("capturemanager")
    builds = config.stash[boot_loaders] = {}
    with capture.global_and_fixture_disabled():
        for module in dict.fromkeys(item.module for item in session.items):
            try:
                builds[module] = module.build_boot_loader(config.option)
            except (BuildError, OSError, subprocess.CalledProcessError) as e:
                pytest.exit(f"{module.__name__}: build failed: {e}", returncode=1)

    if config.option.build_only:
        return True

    try:
        enter_private_netns()
    except (OSError, subprocess.CalledProcessError) as e:
        pytest.exit(
            f"cannot create a private network namespace: {e}\n"
            "Run as root or allow unprivileged user namespaces "
            "(kernel.unprivileged_userns_clone=1, "
            "kernel.apparmor_restrict_unprivileged_userns=0).",
            returncode=1,
        )
    return None


@pytest.fixture(scope="session")
def ap51_binary():
    """The binary under test: $AP51_FLASH or a fresh build of ./ap51-flash."""
    path = os.environ.get("AP51_FLASH")
    if path:
        path = Path(path).resolve()
        if not path.exists():
            pytest.fail(f"AP51_FLASH={path} does not exist")
        return path

    cmd = ["make", "-s", "-C", str(ROOT)]
    if os.environ.get("CC"):
        cmd.append(f"CC={os.environ['CC']}")
    subprocess.run(cmd, check=True)
    return ROOT / "ap51-flash"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    bench = item.funcargs.get("bench")
    if rep.failed and bench:
        if bench.ap51:
            rep.sections.append(("ap51-flash", bench.ap51.output()))
        rep.sections.append(("boot loader console", bench.console()))
        rep.sections.append(("logs", str(bench.rundir)))


@pytest.fixture
def bench(request, ap51_binary):
    # test_flashit.py::test_signed[rsa4096] -> runs/flashit/signed-rsa4096
    mode = request.module.__name__.removeprefix("test_")
    name = re.sub(r"[^\w.]+", "-", request.node.name.removeprefix("test_")).strip("-")
    rundir = request.config.option.workdir / "runs" / mode / name
    shutil.rmtree(rundir, ignore_errors=True)
    rundir.mkdir(parents=True)

    b = Bench(
        ap51_binary,
        request.config.stash[boot_loaders][request.module],
        rundir,
        request.config.option.qemu_timeout,
    )
    yield b
    problems = b.close()
    if problems:
        pytest.fail("; ".join(problems))
