# Source code

For every release, the source code of Linux Guard and the exact source tarballs of the GPL and
LGPL components that are inside the AppImage are attached to the same GitHub release:

- `clamav-1.5.5.tar.gz`
- `pyside-setup-everywhere-src-6.12.1.tar.xz`
- `qtbase-everywhere-src-6.12.1.tar.xz`, `qtsvg-everywhere-src-6.12.1.tar.xz`,
  `qtwayland-everywhere-src-6.12.1.tar.xz`
- `yara-4.5.4.tar.gz`, `yara-python-4.5.4.tar.gz`, `yara-python-4.5.4-sdist.tar.gz` (the PyPI source package, which contains libyara)
- `appimage-type2-runtime-fedfad5.tar.gz`, `libfuse-3.15.0.tar.xz`, `squashfuse-0.5.2.tar.gz`
  (the AppImage runtime and the libraries inside it)
- `openssl-3.5.10.tar.gz` (linked into the yara-python module; rebuilt with
  `build-yara-openssl3.sh`)
- `SHA256SUMS` for all of them

The ClamAV binaries in the AppImage come from the official ClamAV 1.5.5 Linux package published
by Cisco Talos, which is built from the `clamav-1.5.5.tar.gz` above.

## Written offer

For at least three years after a release, I will send the complete corresponding source code
for the GPL and LGPL parts of that release to anyone who asks, for a charge no more than the
cost of the media and postage. Ask by opening an issue in the project's GitHub repository (or a private
security advisory if you prefer not to post publicly). A postal address will be given there on
request. Please say which version of Linux Guard you have.

David Watters
