# Third-party notices

Linux Guard's own code is GPL-2.0-only (see `LICENSE`). The AppImage also contains the
software below. It is shipped unmodified, and its licence texts are in `licenses/` (inside the
AppImage: `usr/share/licenses/linux-guard/`). `BUILD-INFO.txt` inside the AppImage records the
exact versions and the sha256 of the ClamAV package.

| Component | Version | Licence | Notes |
|---|---|---|---|
| ClamAV (`clamscan`, `freshclam`, `sigtool`, libclamav, libfreshclam) | 1.5.5 | GPL-2.0 (see `licenses/clamav/COPYING.txt`) | Official Linux build from Cisco Talos (GitHub release package). Source: `clamav-1.5.5.tar.gz`. |
| libclammspack | 0.8.0 (from ClamAV) | LGPL-2.1 (`licenses/clamav/COPYING/COPYING.LGPL`) | Part of the ClamAV source tarball. |
| Libraries built into libclamav | as in ClamAV 1.5.5 | bzip2, zlib, curl, PCRE, LZMA SDK, regex, file, getopt, YARA, LLVM and others; texts in `licenses/clamav/COPYING/` | The official package links these statically. |
| libclamunrar, libclamunrar_iface | not included | UnRAR licence | Removed from the AppImage. RAR archives are not opened. |
| PySide6-Essentials, Shiboken6 | 6.12.1 | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only | Used under GPL-2.0-only. Texts in `licenses/pyside6-qt/`. Source: `pyside-setup-everywhere-src-6.12.1.tar.xz`. |
| Qt (QtCore, QtGui, QtWidgets, plugins: Wayland, xcb, SVG, image formats) | 6.12.1 | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only for these modules | Used under GPL-2.0-only. Source: `qtbase`, `qtsvg`, `qtwayland` 6.12.1 tarballs. The Qt libraries are loaded as ordinary shared libraries and can be replaced. |
| Python | 3.12 (python-build-standalone) | PSF-2.0 (`licenses/python-PSF-LICENSE.txt`) | The build also contains OpenSSL, SQLite, zlib, xz, libffi, expat and similar permissively licensed libraries, see the python-build-standalone project for the exact list. |
| yara-python | 4.5.4 | Apache-2.0 (`licenses/yara-python/LICENSE`) | Source: `yara-python-4.5.4.tar.gz`. |
| YARA (libyara, inside yara-python) | 4.5.4 | BSD-3-Clause (`licenses/yara/COPYING`) | Source: `yara-4.5.4.tar.gz`. |
| ICU (libicuuc, libicui18n, libicudata) | 73 | ICU / Unicode licence (`licenses/icu/LICENSE`) | Comes inside the PySide6 wheel next to the Qt libraries. |
| Libraries built into Qt (FreeType, HarfBuzz, libpng, PCRE2, zlib, double-conversion and others) | as in Qt 6.12.1 | their own permissive licences | Linked statically into the Qt libraries; see the Qt source tarball (`qtbase-everywhere-src-6.12.1.tar.xz`, folder `src/3rdparty`). |
| OpenSSL | 3.5.x (3.5.10 in the yara-python module and in the bundled Python; 3.5.9 inside ClamAV 1.5.5) | Apache-2.0 (`licenses/openssl/LICENSE-3.5.10.txt`) | Built into the programs, so there is no separate OpenSSL library file. The copy in the yara-python module is linked into our own build of it (`build-yara-openssl3.sh`) and replaces the OpenSSL 1.1.1w that came in the PyPI wheel. |
| libxkbcommon, libxkbcommon-x11 | 1.0.3 (Debian 11 package 1.0.3-2) | MIT/X11 (`licenses/x11-fallback-libs/`) | Fallback copies in `usr/lib/fallback`, loaded only when the system has none. |
| libxcb-xkb, xcb-util, xcb-util-cursor, -image, -keysyms, -renderutil, -wm (icccm) | Debian 11 packages (libxcb 1.14, xcb-util 0.4.0, cursor 0.1.1, image 0.4.0, keysyms 0.4.0, renderutil 0.3.9, wm 0.4.1) | MIT/X11 (`licenses/x11-fallback-libs/`) | As above. Downloaded from deb.debian.org and checked against the sha256 in `build-appimage.sh`. |
| AppImage runtime (type 2, the start of every AppImage file) | commit fedfad5 | MIT (`licenses/appimage-runtime/type2-runtime-LICENSE.txt`) | Added by appimagetool. Statically contains libfuse 3.15.0 (LGPL-2.1, `libfuse-LGPL-2.1.txt`), squashfuse 0.5.2 (BSD-2-Clause), zstd, zlib, mimalloc and musl libc. Source: `appimage-type2-runtime-fedfad5.tar.gz`, `libfuse-3.15.0.tar.xz`, `squashfuse-0.5.2.tar.gz`. |

## Downloaded at run time, not part of the AppImage

- ClamAV signature databases (`main`, `daily`, `bytecode`), fetched with `freshclam` from the
  ClamAV mirrors, under the ClamAV terms.
- Linux Malware Detect signatures, fetched from cdn.rfxn.com. LMD is GPL-2.0 (`licenses/lmd/COPYING.GPL`).
- YARA Forge rules, fetched from the YARA Forge GitHub release. The rules carry their own
  licences, which is why they are not bundled.

## Not included

No malware samples are included anywhere. The tests use the EICAR test string, which is built
in memory when the tests run.

## OpenSSL linking exception

Linux Guard itself is GPL-2.0-only. Because the bundled yara-python module is linked with
OpenSSL 3.5.10 (Apache-2.0), whose licence is not compatible with the GPL-2.0 on its own, Linux Guard is
distributed under GPL-2.0-only with the OpenSSL linking exception. The wording is at the end
of `LICENSE`.
