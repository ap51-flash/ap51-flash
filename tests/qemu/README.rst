.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>

====================================
Tests with real boot loaders in QEMU
====================================

These tests flash real boot loaders. Each test case boots a boot loader in QEMU
and connects it over a tap device to ap51-flash. Afterwards, the test checks
the content of the flash.

There is one pytest file per boot loader configuration:

======================= ============ =========================================
file                    boot loader  what is tested
======================= ============ =========================================
``test_flashit.py``     U-Boot       ``flashit`` with CE images, as on devices
                                     from Open Mesh, Plasma Cloud and Datto
``test_tftp_client.py`` U-Boot       TFTP download of a single file, as on the
                                     Zyxel NBG6817 and the Open Mesh MR500
``test_tftp_server.py`` U-Boot       TFTP upload to the boot loader, as on
                                     Ubiquiti devices
``test_netconsole.py``  U-Boot       network console, as on the Alfa Network
                                     AP121F
``test_redboot.py``     RedBoot      telnet console with CI images, for flashes
                                     with 4 MB and 8 MB
======================= ============ =========================================

Requirements
============

All tests need:

* Python 3 with pytest
* ``make`` and a C compiler, to build ap51-flash
* ``ip`` from iproute2 and ``/dev/net/tun``
* a network connection for the first run, to download the boot loader

U-Boot
------

* ``qemu-system-aarch64``. Version 10.0 works. The flash emulation of 8.2 (Ubuntu
  24.04) doesn't: U-Boot can't write the flash.
* ``git``, ``bison``, ``flex`` and the OpenSSL headers
* an aarch64 cross compiler. Without one, the toolchain from kernel.org is
  downloaded.
* ``cryptography`` for Python, only for ``test_flashit.py`` and ``usign.py``

On Debian or Ubuntu::

  apt install build-essential iproute2 python3-pytest qemu-system-arm git \
      bison flex libssl-dev gcc-aarch64-linux-gnu python3-cryptography

RedBoot
-------

* ``qemu-system-mipsel``
* a MIPS cross compiler with C++ support
* ``patch`` and ``tcl``
* the 32 bit ``libstdc++`` for x86, for the prebuilt ``ecosconfig``

On Debian or Ubuntu::

  apt install build-essential iproute2 python3-pytest qemu-system-mips \
      g++-mips-linux-gnu patch tcl lib32stdc++6

Running
=======

::

  python3 -m pytest tests/qemu                               # all tests
  python3 -m pytest tests/qemu/test_flashit.py               # one flash mode
  python3 -m pytest tests/qemu/test_flashit.py -k rsa4096    # one test case
  python3 -m pytest tests/qemu/test_flashit.py --build-only  # only build

Root is not needed. The boot loaders are downloaded and built first. Then the
tests run in a private network namespace, and in a user namespace when not
started as root. Run ``tests/simulated`` separately, not in the same pytest
call.

Additional pytest options:

``--build-only``
  build the boot loaders of the selected tests, but don't run the tests

``--qemu-timeout``
  time limit for each step of a test in seconds, default: 120

``--uboot-version``
  U-Boot tag to test, or ``latest`` for the newest release

``--workdir``
  directory for downloads, builds and logs, default: ``tests/qemu/work``

Environment variables:

``AP51_FLASH``
  ap51-flash binary to test. Default: build the one of this repository.

``CROSS_COMPILE``
  prefix of another cross compiler. The default is ``aarch64-linux-gnu-`` for
  U-Boot and ``mips-linux-gnu-`` for RedBoot.

The finished boot loaders are in ``boot-loaders/`` of the work directory. They
are only built again when their version, patches or configuration changed.

Logs
----

A failed test prints the output of ap51-flash and the console of the boot
loader. Each test case also has its own directory in the work directory, e.g.
``runs/flashit/signed-rsa4096/`` for ``test_flashit.py::test_signed[rsa4096]``.
It contains:

``console.log``
  serial console of the boot loader

``ap51-flash.log``
  output of ap51-flash

``image.bin``
  image given to ap51-flash

``flash.img``
  content of the flash after the test. For RedBoot with a 4 MB flash, this is
  ``flash-cfi.img``.

``net.pcap``
  network traffic

U-Boot tests
============

``uboot.py`` clones U-Boot, applies the patches from ``patches/`` and builds it
for the arm64 virt machine of QEMU. The configuration is
``qemu_arm64_defconfig`` with ``common.config`` and the ``.config`` file of the
flash mode, e.g. ``flashit.config``.

The patches add:

* the commands ``flashit`` and ``datachk``
* the signature check of ``flashit``
* the variable ``arp_target_mac_addr``: target hardware address of ARP
  requests. Some boot loaders send their model name there and ap51-flash uses it
  to detect the device.
* the variable ``tftpsrcp`` for the TFTP server: port for its answers

U-Boot itself is in the first flash bank of QEMU. The test writes the second
one before the start:

======== ======= =============================================================
offset   size    content
======== ======= =============================================================
0x00000  256 KiB U-Boot environment with the network setup and the boot script
0x40000  256 KiB key block, only used by ``test_flashit.py``
0x80000  rest    firmware
======== ======= =============================================================

flashit
-------

U-Boot sends the model name in its ARP requests. ap51-flash detects the device
and serves a CE01 image with a kernel and a rootfs. ``flashit`` downloads
``fwupgrade.cfg`` and the files listed there, checks them and writes them to
the flash. ``datachk`` then checks the flash, and QEMU is powered off.

``flashit`` can check the signature of ``fwupgrade.cfg``:

* With a key block in the flash, ``fwupgrade.cfg.sig`` must hold a signature
  which matches one of the keys. Otherwise the image is rejected and the flash
  stays untouched.
* Without a readable key block, unsigned images are accepted.

See `Keys and signatures`_ for the tool which creates both.

TFTP client
-----------

U-Boot finds no valid firmware and downloads a single file: ``ras.bin`` like
the Zyxel NBG6817 or ``mr500.bin`` like the Open Mesh MR500. It writes the file
to the flash as it is and resets. A real Zyxel boot loader would check and
split the file. After the reset, U-Boot checks the CRC32 of the firmware.

ap51-flash reports the end of the flashing when it gets an ARP packet of the
device, or after an estimated time. ``test_timer`` sends no ARP packet.

TFTP server
-----------

U-Boot has the IP address of the Ubiquiti recovery mode. It finds no valid
firmware and runs ``tftpsrv``, and ap51-flash uploads the image. U-Boot writes
it to the flash as it is and resets. A real Ubiquiti boot loader would unpack
it. The test images only have the magic of a Ubiquiti image.

After the reset, U-Boot checks the CRC32 of the firmware. Then it waits 11
seconds and sends an ARP request, like a booted firmware. ap51-flash reports
the end of the flashing when it gets an ARP packet after 10 seconds of silence.

Network console
---------------

U-Boot has the MAC address, the IP addresses and the upgrade script ``fw_upg``
of the Alfa Network AP121F. Only the flash address differs. The button is not
emulated: U-Boot starts the network console when it finds no valid firmware.

ap51-flash starts ``fw_upg`` over the network console and serves a uImage.
After the reset, U-Boot checks the checksums of the firmware and QEMU is
powered off. The firmware is not started.

RedBoot tests
=============

``redboot.py`` downloads eCos 3.0 and the configuration tool ``ecosconfig``, a
prebuilt program from eCosCentric. Both are checked against a SHA-256 checksum.
RedBoot is built for the MIPS Malta board of QEMU with ``redboot/redboot.ecm``.

The patches in ``redboot/patches/`` make eCos build with a current GCC. They
add support for the devices of QEMU and the features of the Atheros RedBoot
versions which ap51-flash needs, e.g. ``fis load -l``.

ap51-flash uses the telnet console of RedBoot to load and flash a CI image, and
to set the boot script. After the reset, RedBoot runs this script and starts
the new kernel. The kernel (``redboot/kernel.c``) checks itself and prints the
result on the console.

RedBoot always starts from the CFI flash of the board. ap51-flash uses
different flash addresses for 4 MB and 8 MB, so the firmware is stored in
different places:

==== ============== ==========================================================
size address        storage
==== ============== ==========================================================
4 MB ``0xbfc00000`` CFI flash of the board
8 MB ``0xa8000000`` RAM of the board, as QEMU has no larger flash for it. A
                    file backs the RAM, so it survives the reset.
==== ============== ==========================================================

Keys and signatures
===================

``test_flashit.py`` creates its key blocks and signatures with ``usign.py``. The
tool also works on its own::

  # key block for the boot loader, from certificates or keys
  tests/qemu/usign.py keyblock keys.bin a.crt b.crt

  # add fwupgrade.cfg*.sig files to a CE01 image
  tests/qemu/usign.py sign-ce01 image.bin signed.bin a.key

  # detached signature block for any file
  tests/qemu/usign.py sign fwupgrade.cfg fwupgrade.cfg.sig a.key

RSA keys with 2048 to 4096 bits are supported, e.g.::

  openssl genpkey -algorithm RSA -out a.key -pkeyopt rsa_keygen_bits:2048
  openssl req -batch -new -x509 -key a.key -out a.crt
