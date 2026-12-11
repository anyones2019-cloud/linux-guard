# AppImageHub: PR 13214 "Add Linux Guard" - what to do after the 1.0.6 release (DRAFT, NOT POSTED)

Read on 10 Dec 2026, 20:00 GMT (read only):
- PR https://github.com/AppImage/appimage.github.io/pull/13214 is **open**, not merged.
- Label: `error-app-exits`.
- Changed file: `data/Linux_Guard` (added), content is exactly one line:
  `https://github.com/anyones2019-cloud/linux-guard/`
  So the data file has the right name (the application's name, `_` for the blank) and holds the
  **repository** URL, not a link to a file. **It does not need a new URL**: the test takes the
  AppImage from the newest release, which will be v1.0.6 once it is published.
- Bot comment 7 Dec 23:00 GMT tested the v1.0.4 AppImage: "The application exited within 11 seconds
  instead of showing a window", label compatibility "references glibc 2.38", and the name warning
  about "Linux". David replied on 8 Dec 00:50 GMT that v1.0.5 would bundle libxkbcommon-x11 and
  libxcb-cursor and that he would comment `/retest`. v1.0.5 was never released, so 1.0.6 is the
  first release with that fix.

## Checks on the 1.0.6 AppImage (run locally)
| check | result | note |
|---|---|---|
| desktop-file-validate on the AppDir's `io.github.anyones2019_cloud.LinuxGuard.desktop` | **PASS** | no messages |
| appstreamcli validate --no-net on `usr/share/metainfo/io.github.anyones2019_cloud.LinuxGuard.appdata.xml` | **PASS** | AppStream 1.0.5: "Validation was successful: pedantic: 1" |
| appdir-lint.sh (AppImage/AppImages) | **PASS** | "Lint found no fatal issues", no warnings (after giving it the mimetype command it needs; without it, it wrongly said the icon was not PNG - .DirIcon -> the 256 px PNG) |
| type 2 AppImage with SquashFS | **PASS** | ELF runtime bytes 8-10 = `41 49 02` ("AI", type 2); SquashFS 4.0 superblock at offset 944632, compression zstd |
| main window offline, plain X (Xvfb 1280x800), C locale, no D-Bus/portal, no dark preference, Ubuntu 22.04 rootfs | **PASS** | the normal `gui` start (no gui-check) showed the light main window in screenshots at 3, 10 and 28 s, stayed open until stopped; gui-check reported xcb, fusion, colours=light. Screenshots: /workspace/linux-guard-106-notes/hub-rebuild/ |
| glibc symbols <= 2.35 (Ubuntu 22.04) | **PASS** | all 58 ELF files (57 in the AppDir + the runtime) need at most GLIBC_2.34. The YARA module (`yara.cpython-312-x86_64-linux-gnu.so`, OpenSSL 3.5.10 static) was rebuilt inside an Ubuntu 22.04 root filesystem (glibc 2.35, gcc 11.4) by `build-yara-openssl3.sh`; `import yara`, a string rule and `import "hash"` work on the Ubuntu 22.04 rootfs. The first 1.0.6 build needed GLIBC_2.38 and failed to import there (checked again with the saved old .so). |

The glibc problem is fixed: the AppImage was rebuilt on 10 Dec 2026 (20:12 UK time) from main 6f1721c
(no source change, no version change) with the YARA module compiled on Ubuntu 22.04. New AppImage
sha256 346e1ce6462bffc0f1f7e93c91dda1d4291bfe8e007b2d97e96d5f5d223460b3, 81,574,392 bytes. The checks above were
all run on this rebuilt file; the 143 unit tests (1 skipped, as before) and the smoke test on
ubuntu-22.04, ubuntu-24.04, debian-12, debian-13, fedora-latest, arch, opensuse-tumbleweed and
mint-22 pass. Offline light window screenshots of the rebuild: /workspace/linux-guard-106-notes/hub-rebuild/.
The old build's files were deleted. The AUR checksum and /workspace/release-assets-106/SHA256SUMS
were updated.

## Draft comment for PR 13214 (post only after the v1.0.6 release exists, and only with David's OK)
(The old draft A is removed: it was for releasing the first build with the glibc 2.38 YARA module.)

Use this one (the rebuilt 1.0.6 has no glibc 2.38 requirement) - "draft B":

    /retest

    Linux Guard 1.0.6 is released now: https://github.com/anyones2019-cloud/linux-guard/releases/tag/v1.0.6
    Fixed: the missing libxkbcommon-x11 and libxcb-cursor libraries are bundled (loaded only when the
    system has none), so the window opens on a minimal X session without network, and the YARA module
    is rebuilt so nothing needs a glibc newer than 2.35.

(The README says a comment that says a new release is out can re-test a failed PR automatically;
`/retest` is the explicit way.)
