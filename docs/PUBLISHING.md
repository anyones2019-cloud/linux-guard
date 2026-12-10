# Publishing checklist

Nothing here has been done yet. Do it in this order.

1. Create the repository on GitHub: name `linux-guard`, public, no README/licence/gitignore
   (they are already here).
   - Description: `Desktop virus scanner, Downloads watch and firewall helper for Linux, built on ClamAV (AppImage)`
   - Topics: `antivirus`, `clamav`, `malware`, `yara`, `appimage`, `linux`, `firewalld`, `pyside6`,
     `qt`, `kde-plasma`, `fedora-kinoite`, `security`
   - Enable private vulnerability reporting (Settings, Security).
2. Push the local repository (`git remote add origin ...`, `git push -u origin main`).
3. The GitHub account is `anyones2019-cloud`. It is already set in `data/Linux_Guard`.
   (`build-appimage.sh` still defaults to the placeholder `OWNER`, so always pass the name when
   building for release.)
4. Build the release files with the real name. This is important: the update information inside
   the AppImage contains the account name.
   `./make-release.sh anyones2019-cloud` writes `release-assets/` (lean AppImage, `.zsync`, the source
   tarballs and `SHA256SUMS`). Run the tests first: `tests/run-tests.sh`.
5. Create the tag and release `vX.Y.Z` (for example `v1.0.5`; "Latest", not a pre-release).
   Paste that version's part of `CHANGELOG.md` as the notes. Attach everything in `release-assets/`:
   - `Linux-Guard-x86_64.AppImage`
   - `Linux-Guard-x86_64.AppImage.zsync`
   - `SHA256SUMS`
   - `clamav-1.5.5.tar.gz`, `pyside-setup-everywhere-src-6.12.1.tar.xz`,
     `qtbase-everywhere-src-6.12.1.tar.xz`, `qtsvg-everywhere-src-6.12.1.tar.xz`,
     `qtwayland-everywhere-src-6.12.1.tar.xz`, `yara-4.5.4.tar.gz`, `yara-python-4.5.4.tar.gz`, `yara-python-4.5.4-sdist.tar.gz` (the PyPI source package, which contains libyara),
     `appimage-type2-runtime-fedfad5.tar.gz`, `libfuse-3.15.0.tar.xz`, `squashfuse-0.5.2.tar.gz`,
     `openssl-3.5.10.tar.gz` (linked into the yara-python module; `tools/build-yara-u2204.sh` rebuilds it on Ubuntu 22.04, which keeps the glibc requirement at 2.35)
   Only one `.AppImage` file may be attached (AppImageHub picks it from the release).
   Do not attach the "full" build that has the ClamAV databases inside; keep that one private.
6. Check the update path: put an older build next to Gear Lever, or run
   `./Linux-Guard-x86_64.AppImage --appimage-updateinformation` and then
   `appimageupdatetool` on an older copy once a second release exists.
7. AppImageHub: fork https://github.com/AppImage/appimage.github.io, add the single file
   `data/Linux_Guard` (content: `https://github.com/anyones2019-cloud/linux-guard/`) and open a
   pull request that changes only that file.

Before every later release: bump `__version__` in `src/linuxguard/__init__.py`, add a
`<release>` to `packaging/linux-guard.metainfo.xml.in`, add a section to `CHANGELOG.md`, run the
tests, run `make-release.sh`, and attach the same set of files (including the source tarballs of
any component whose version changed).

The tag also starts the "Distro test" workflow (`.github/workflows/distro-test.yml`): it downloads
the release AppImage (it waits up to six minutes for the release files) and starts it on Ubuntu
22.04 and 24.04, Debian 12, Fedora, Arch, openSUSE Tumbleweed, Linux Mint 22 and Alpine (Alpine is
expected to fail: it uses musl, not glibc), including the theme checks. If the release files were
attached later than that, run it again from the Actions tab ("Run workflow", with the tag).
