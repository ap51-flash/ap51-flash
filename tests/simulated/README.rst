.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>

=================================
Tests with simulated boot loaders
=================================

The tests run the real ``ap51-flash`` binary against emulated boot loaders.
Each test creates a veth pair. ap51-flash listens on one end. The emulated
devices send and receive raw ethernet frames on the other end. All of it
happens in a private network namespace, so the host network is not touched.

Covered flash modes:

* TFTP client (U-Boot ``flashit``): every Open Mesh, Plasma Cloud and Datto
  model with CE images, MR500 with u-boot images, Zyxel
* TFTP server: Ubiquiti
* RedBoot telnet: 4 MiB and 8 MiB flash layouts
* Netconsole: Alfa Network AP121F
* images embedded into the binary

The emulators check every frame from ap51-flash (checksums, lengths, TCP
sequence numbers, TFTP block numbers) and compare the received data with the
generated image.

Requirements
============

* Python 3 with pytest
* ``ip`` from iproute2
* ``make`` and a C compiler for the embedded image tests

Running
=======

As root::

  sudo python3 -m pytest tests/simulated

As normal user, if unprivileged user namespaces are allowed::

  python3 -m pytest tests/simulated

The test process moves itself into a new network namespace (and user
namespace when not root) before any test starts.

Environment variables:

``AP51_FLASH``
  binary to test. Default: ``./ap51-flash``, built when missing.

``AP51_FLASH_SKIP_EMBEDDED``
  skip the tests that build ap51-flash with embedded images.

``CC``, ``CFLAGS``, ``LDFLAGS``
  used for the build with embedded images, e.g. to enable sanitizers.

Layout
======

``emu/packets.py``
  ethernet, ARP, IPv4, UDP, TCP, ICMP and TFTP encoding and strict parsing

``emu/device.py``
  raw socket and the base class of an emulated device, including a TFTP
  client with optional packet loss and duplicate ACKs

``emu/bootloaders.py``
  the emulated boot loaders

``../harness/ap51.py``
  control of the ap51-flash process

``../harness/netns.py``
  private network namespace and veth pairs

``../harness/images.py``
  generators for CE, CI, ubiquiti, u-boot and Zyxel images
