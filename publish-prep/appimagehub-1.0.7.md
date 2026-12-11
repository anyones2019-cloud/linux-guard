# AppImageHub: PR 13214 "Add Linux Guard" - what to do after the 1.0.7 release (DRAFT, NOT POSTED)

State (read 10 Dec 2026, read only): PR https://github.com/AppImage/appimage.github.io/pull/13214 is open,
label `error-app-exits`, data file `data/Linux_Guard` holds `https://github.com/anyones2019-cloud/linux-guard/`.
It needs no new URL: the test takes the AppImage from the newest release (v1.0.7 once published).
The bot's v1.0.4 test: exited within 11 s (missing libxkbcommon-x11 / libxcb-cursor) and "references glibc 2.38".

## Checks on the 1.0.7 AppImage (run locally, 10 Dec 2026)
| check | result | note |
|---|---|---|
| desktop-file-validate on `io.github.anyones2019_cloud.LinuxGuard.desktop` | **PASS** | no messages |
| appstreamcli validate (with and without --no-net) | **PASS** | "Validation was successful: pedantic: 1" |
| appdir-lint.sh | **PASS** | "Lint found no fatal issues" |
| type 2 AppImage, SquashFS zstd | **PASS** | bytes 8-10 = `41 49 02`, `hsqs` at 944632, compression 6 (zstd) |
| icon | **PASS** | `.DirIcon` is a 256 px PNG; hicolor 16, 22, 24, 32, 48, 64, 128, 256, 512 |
| main window offline, plain X (Xvfb 1280x800), C locale, no D-Bus/portal, no dark preference, Ubuntu 22.04 rootfs, no network | **PASS** | light window at 3, 10 and 28 s, still running; screenshots in /workspace/linux-guard-107-notes/hub/. The update check runs in a background thread and cannot delay the window. |
| glibc <= 2.35 | **PASS** | 58 ELF files, newest GLIBC_2.34 (the YARA module, built on Ubuntu 22.04). `import yara`, a string rule and `import "hash"` work on the Ubuntu 22.04 rootfs. |
| bwrap smoke on ubuntu-22.04, ubuntu-24.04, debian-12, debian-13, fedora-latest, arch, opensuse-tumbleweed, mint-22 | **PASS** | EICAR scan, gui off/xcb, 12/12 theme cases each |

Build: AppImage sha256 7d07903e7f0f37ee33f4164def27385ca60e64b875d1a0647b9a8497e50c8e79, 81,611,256 bytes, from main 8e44120.

## Draft comment for PR 13214 (post only after the v1.0.7 release exists, and only with David's OK) - "draft B"

    /retest

    Linux Guard 1.0.7 is released now: https://github.com/anyones2019-cloud/linux-guard/releases/tag/v1.0.7
    The missing libxkbcommon-x11 and libxcb-cursor libraries are bundled (loaded only when the system
    has none), so the window opens on a minimal X session without network, and the YARA module is built
    on Ubuntu 22.04 so nothing needs a glibc newer than 2.35.
