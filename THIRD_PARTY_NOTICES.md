<h1 align="center">Third-Party Notices // What Comes With Rux-NetMap</h1>

Rux-NetMap is published by Onlyrutsuu under the [MIT licence](LICENSE). Its packages also deliver the work of other
people, which stays under its own licence. This file names every component. The texts of the licences are in the folder
[licenses](licenses), and the exact versions in the inventory published next to each package (`.cdx.json`).

<h2 align="center">Data // In Every Package</h2>

| Component | File | Licence |
|---|---|---|
| IEEE address prefixes, through systemd | `ruxnetmap/data/oui.csv` | LGPL-2.1-or-later ([text](licenses/LGPL-2.1.txt)) |
| B612 and B612 Mono 1.008 | `ruxnetmap/data/fonts` | OFL-1.1 ([text](licenses/OFL-1.1-B612.txt)) |
| endoflife.date | `ruxnetmap/data/support.json` | MIT ([text](licenses/MIT-endoflife.date.txt)) |

**IEEE address prefixes.** 51 805 associations between a prefix and an organisation, from the public registries MA-L
(24 bits), MA-M (28 bits) and MA-S (36 bits) of the
[IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/). They were read in the file
[hwdb.d/20-OUI.hwdb](https://github.com/systemd/systemd/blob/main/hwdb.d/20-OUI.hwdb) of systemd dated 13 March 2026,
and keep its names and prefixes. The general licence of systemd is LGPL-2.1-or-later. According to the
[notice reproduced by Debian](https://sources.debian.org/src/ieee-data/20240722/debian/copyright/), IEEE claims no
copyright on its public directory and does not restrict its distribution.

| File | SHA-256 |
|---|---|
| Source, `20-OUI.hwdb` | `fc4adb6bf3bf14bd4451e65f07fd441446820ab3fbc93df3359aeb79169a7802` |
| Delivered, `oui.csv` | `de42f1d8c4d36527ad7b201194b9322052f9da06f46ded5e4e6e7d79a0eddd20` |

**B612 and B612 Mono.** Copyright 2012 The B612 Project Authors (https://github.com/polarsys/b612). Five font files of
the version 1.008, as published in the Google Fonts collection and without modification. The reports in HTML and PDF
contain these fonts, which their licence allows.

**endoflife.date.** Copyright 2020 endoflife.date contributors. End of support dates of 21 products, read in the public
files of [endoflife.date](https://endoflife.date) by `scripts/update_support.py`. The field `checked` gives the date.

**Rux-Terminal.** This was the first title of the repository. The versions 1.0.0 and 1.1.0 delivered its licence under this
name ([text](licenses/MIT-Rux-Terminal.txt)), and it is still delivered. It is the same text as [LICENSE](LICENSE): MIT,
Copyright (c) 2026 Rufus.

The Python wheel only contains these components. What follows concerns the portable packages of Windows and Linux.

<h2 align="center">Programs // In the Portable Packages</h2>

| Component | Role | Licence |
|---|---|---|
| Qt 6.12.1 | Interface and PDF reports | LGPL-3.0-only ([LGPL](licenses/LGPL-3.0.txt), [GPL](licenses/GPL-3.0.txt)) |
| PySide6_Essentials and shiboken6 6.12.1 (Qt for Python) | Access to Qt | LGPL-3.0-only |
| ICU 73 | Used by Qt on Linux | Unicode-DFS-2016 ([text](licenses/ICU.txt)) |
| CPython | Python and its standard library | PSF-2.0 |
| pyinstaller | Start of both programs | GPL-2.0-or-later with an exception for programs made with it |
| pyinstaller-hooks-contrib | One file executed at the start | Apache-2.0 |
| pysnmp and pyasn1 | SNMPv3 | BSD-2-Clause |
| cryptography, which contains OpenSSL | Encryption of SNMPv3 | Apache-2.0 or BSD-3-Clause |
| cffi | Used by cryptography | MIT-0 |
| keyring | Credential store of the system | MIT |
| jaraco.classes, jaraco.context, jaraco.functools, more-itertools | Used by keyring | MIT |
| SecretStorage and jeepney | Credential store of Linux | BSD-3-Clause and MIT |
| pywin32-ctypes | Credential store of Windows | BSD-3-Clause |

The licences without a link are in the folder `licenses/python` of these packages. Python contains Expat (MIT), zlib
(Zlib), mpdecimal (BSD-2-Clause) and, on Windows, OpenSSL ([Apache-2.0](licenses/Apache-2.0.txt)), SQLite (public
domain), bzip2 (its own licence), XZ Utils (public domain and 0BSD) and libffi ([MIT](licenses/MIT-libffi.txt)).

The Qt libraries contain code of other projects, such as FreeType, HarfBuzz, libpng, PCRE2 and data of the Unicode
Consortium. [Qt-components.txt](licenses/Qt-components.txt) gives all of them with their licences. Portions of this
software are copyright © 2023 and 2026 The FreeType Project (https://freetype.org). All rights reserved.

**Microsoft Visual C++ runtime.** The Windows packages contain `msvcp140*.dll` and `vcruntime140*.dll`, which Python and
Qt need. They are redistributable code of Microsoft Visual Studio, copyright Microsoft Corporation. They may only be
distributed with a program that uses them, for Windows, and their notices may not be changed.

<h2 align="center">Linux // Libraries of the System That Builds</h2>

The portable archive of Linux contains libraries of Ubuntu 24.04, so that it starts on other distributions. Each one is
under the terms of the file of the same name in `licenses/system`.

| Source packages of Ubuntu | Role |
|---|---|
| libx11, libxau, libxdmcp, libxcb, libxkbcommon, xcb-util, xcb-util-cursor, xcb-util-image, xcb-util-keysyms, xcb-util-renderutil, xcb-util-wm | Display and keyboard |
| fontconfig, freetype, libpng1.6, brotli, expat | Fonts |
| glib2.0, dbus, systemd, libcap2, libgcrypt20, libgpg-error, lz4, libbsd, libmd, pcre2, util-linux | Services of the system |
| openssl, sqlite3, libffi, bzip2, xz-utils, zlib, libzstd, mpdecimal | Used by Python and Qt |
| gcc-14 | libgcc and libstdc++, under the GPL-3.0 with the GCC Runtime Library Exception |

The inventory gives their exact versions. The sources of each version are on
`https://launchpad.net/ubuntu/+source/NAME/VERSION`.

<h2 align="center">Qt // Your Rights and How to Replace It</h2>

Rux-NetMap uses Qt and Qt for Python under the GNU Lesser General Public License, version 3. You may modify these
libraries, use the modified ones with Rux-NetMap, and examine the program to correct your modifications.

- **Sources.** [Qt 6.12.1](https://download.qt.io/official_releases/qt/6.12/6.12.1/) and
  [Qt for Python 6.12.1](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/).
- **Replace the files.** The libraries are ordinary files next to the programs. Put your build of the same version in
  their place, with the same names:

  | System | Libraries | Plugins |
  |---|---|---|
  | Windows | `_internal\PySide6\Qt6*.dll` | `_internal\PySide6\plugins` |
  | Linux | `_internal/PySide6/Qt/lib/libQt6*.so.6` | `_internal/PySide6/Qt/plugins` |

- **Rebuild everything.** The sources of Rux-NetMap contain all that is needed to make the packages with another version
  of Qt: see [docs/PACKAGING.md](docs/PACKAGING.md).

No module of Qt that is only published under the GPL is delivered.

<h2 align="center">Not Included // What You Install Yourself</h2>

Rux-NetMap uses these programs when it finds them on the computer. It never delivers them, never downloads them, and
does not contain any part of them.

- **Nmap** is under the [Nmap Public Source License](https://nmap.org/npsl/). Its section 3 extends its conditions to
  programs made to start Nmap and read its results, and to installers that contain or download it. They are not the
  conditions of the MIT licence. The same section says that it does not aim to control the programs that need none of the
  rights it grants, for example because they start the Nmap that their user already installed. This is what Rux-NetMap
  does, and why it never delivers nor downloads Nmap. It reads none of the data files of Nmap. The official Windows
  version also contains Npcap, which needs a permission of its own (section 10).
- **Npcap** is not free software and [may not be redistributed](https://npcap.com/oem/redist.html) without a permission.
  Its free version is limited to five computers, except when it only serves Nmap, Wireshark or Microsoft Defender for
  Identity.
- **TShark** and **dumpcap** (Wireshark, GPL-2.0-or-later) and **iPerf3** (BSD-3-Clause) come from your distribution or
  from their official sites.
- **Public vulnerability data** (NVD, CISA KEV, FIRST EPSS, OSV) is downloaded only when you ask for it, from its
  publishers and under their conditions. This product uses data of the NVD but is not endorsed or certified by the NVD.

<h2 align="center">Tools // Used by the Build</h2>

altgraph, packaging, pefile, pycparser and setuptools take part in the build. Nothing of them is delivered.
