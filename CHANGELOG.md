# Changelog

## 1.0.4 - 2026-12-07

- The app ID is now `io.github.anyones2019_cloud.LinuxGuard`. In 1.0.3 it was
  `io.github.anyones2019-cloud.LinuxGuard`, and AppStream warns about the hyphen in that name,
  which can stop the app being listed on AppImageHub. The menu entry, the desktop shortcut and
  the icon now use the new ID as their file name. Nothing else changes for you.
- When you start 1.0.4, it looks for a menu entry, desktop shortcut or icon left by an older
  version (`linux-guard.desktop`, `linux-guard.png`) and moves it to the new name, so you do not
  end up with two "Linux Guard" items in the menu. Uninstall removes both the new and the old
  names. Menu entries made by Gear Lever are left alone.

## 1.0.3 - 2026-12-07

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

## 1.0.2 - 2026-12-07

New
- Virus signatures (ClamAV, Linux Malware Detect, YARA) are refreshed before quick, full, custom,
  email and check-up scans when the last good refresh is older than an hour. Settings:
  `settings scan-update on|off`, `settings update-interval MINUTES`, and a checkbox and box in
  the window. `--no-update` skips it for one scan.
- A refresh never stops a scan: offline, a rate limit or a failure is logged and the scan uses
  the signatures it has. At most one attempt, a 30 minute back-off after a failure, 6 hours after
  a rate limit, and a lock so two updates never run together.
- Scan output and `status` show the signature version, how old it is and when it was last
  refreshed. `version` shows where the app is running from.
- `full` scan (home folder, skipping caches and Steam game libraries) and a button for it.
- Uninstall: command (`uninstall [--purge] [--remove-app] [--keep-firewall] [--yes]`), menu entry
  and a button in the window. It puts the firewall back and deletes the `linux-guard` zone.
- AppImage update information (GitHub Releases, zsync) so Gear Lever and AppImageUpdate can
  update it. Works with Gear Lever: no second menu entry, no extra copy, the services follow the
  file if it is moved or renamed.
- Background services check that the AppImage still exists, so a deleted file leaves nothing failing.
- GPL-2.0-only licence, third-party notices, source offer, AppStream metadata.

Fixed
- A scan that met unreadable files (for example in /tmp) printed a blank "ClamAV error:". It now
  says how many files were skipped for lack of permission, and shows the real message when
  ClamAV has one.
- Folders starting with the name of a skipped system folder (such as `/sysroot`) were skipped
  because of a plain prefix test. USB sticks under `/run/media` and `/dev/shm` are scanned again.
- File names with spaces, non-UTF-8 bytes or accents are passed to ClamAV safely; names with a
  line break are skipped and counted.
- Broken links and links that point back up the tree are never followed. Missing paths are
  reported.
- Settings with wrong types or ranges fall back to defaults instead of crashing.
- The log is rotated at 5 MB and writing to it can no longer raise.
- Missing tools and hung commands give an error code instead of an exception.
- Signature files are copied atomically; a full disk cannot leave half a database. The Linux
  Malware Detect version check is numeric.
- The YARA rules reload when an update replaces them.
- freshclam gets a time limit and a single attempt.
- Downloads watch: handles event queue overflow, a recreated folder, files that arrived while it
  was off, too-large files, and a scanner failure (retries once).
- Quarantine: restoring an email puts a `.eml` in Downloads, restore cleans up after a failure,
  tar archives keep hard links when cleaned, a damaged entry no longer stops the purge.
- Firewall: the previous zone is kept after a partial failure; undo falls back to
  FedoraWorkstation then public; clear message when neither pkexec nor sudo exists.
- Email scan unpacks in batches limited by size, and stops with a clear message if the disk is
  full.
- `install-desktop` outside an AppImage gives a message instead of a traceback.
- The window waits for running tasks when it is closed, and results of quick tasks are no longer
  lost.
- Odd characters in file names no longer crash terminal output.

Changed
- The ClamAV UnRAR library is no longer included (its licence is not free). RAR archives are not
  opened.
- The published AppImage has no signatures inside; they download on first use.

## 1.0.1 - 2026-12-06

- Fixed `quick` reporting its own files inside `/tmp/.mount_*` as the EICAR test file. The test
  string is now built at run time and AppImage mounts are skipped.
- Added `quarantine clear-false`.

## 1.0.0 - 2026-12-06

- First version: ClamAV scanning with Linux Malware Detect signatures and YARA Forge rules,
  Downloads watch, email attachment scan, quarantine with cure and delayed delete, firewalld
  hardening, Qt window, command line and text menu.
