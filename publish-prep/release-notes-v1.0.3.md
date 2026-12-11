- The YARA module is now built with OpenSSL 3.5.10 instead of the OpenSSL 1.1.1w that came in
  the PyPI wheel. OpenSSL 1.1.1 is end of life. OpenSSL is linked into the module, so there is
  no separate OpenSSL library file. The YARA Forge core rules load the same as before
  (5074 rules).
- The licence now has the OpenSSL linking exception, because OpenSSL 3 is Apache-2.0 and that
  does not fit GPL-2.0 on its own.
- Folders in /tmp that belong to the system and only root can open (systemd's private folders,
  snap and the like) are no longer listed one by one. They are shown as one line, for example
  "10 system-private folders skipped (normal)".
- The update information inside the AppImage now points at the GitHub account
  anyones2019-cloud, so Gear Lever and AppImageUpdate can find new releases.

