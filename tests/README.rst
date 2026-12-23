.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>

=====
Tests
=====

``simulated/``
  pytest suite with boot loaders simulated in Python. See its ``README.rst``::

    python3 -m pytest tests/simulated

``harness/``
  code which doesn't depend on the simulation: control of the ap51-flash
  process, network namespaces and image generators
