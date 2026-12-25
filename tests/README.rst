.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>

=====
Tests
=====

There are two independent pytest suites. Both run the real ``ap51-flash`` binary
in a private network namespace and don't need root:

``simulated/``
  boot loaders simulated in Python. It covers all flash modes and checks every
  frame of ap51-flash::

    python3 -m pytest tests/simulated

``qemu/``
  real boot loaders in QEMU. It needs cross compilers and downloads the boot
  loaders::

    python3 -m pytest tests/qemu

The ``README.rst`` in each directory has the details. ``harness/`` holds the
code used by both: control of the ap51-flash process, network namespaces and
image generators.
