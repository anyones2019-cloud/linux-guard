# Security

Linux Guard is a spare-time project maintained by one person.

## Reporting a problem

Please use the project's GitHub page:

- For something sensitive, use "Report a vulnerability" under the Security tab (private
  advisory). Please do not post details in a public issue first.
- For everything else, open an issue.

There is no other contact address yet. I will look at reports as soon as I can, but I cannot
promise a response time.

## Supported versions

Only the latest release gets fixes.

## What is in scope

- Linux Guard's own code: quarantine, cure/restore, the Downloads watch, the firewall scripts
  it runs as root, and the update logic.
- Mistakes that cause a clean file to be changed or deleted, or that run something with more
  rights than it should.

Problems in ClamAV, Qt, Python or the other bundled software should be reported to those
projects, although I am happy to hear about them so I can ship an updated build.

## Things to know

- The firewall step runs a generated shell script as root through `pkexec` or `sudo`, after
  you enter your password (once per Harden or Undo). The script is built from fixed text and a
  few values read from firewalld, ufw and NetworkManager (quoted). You can read exactly what it
  does in `src/linuxguard/firewall.py`. Reading the firewall status never runs anything as root
  and never asks polkit for a password (it checks with `pkcheck`, non-interactively, first).
- Quarantined files are scrambled and mode 000. That keeps them from running by accident. It is
  not encryption.

## Bundled OpenSSL

The AppImage contains OpenSSL 3.5.x in three places:

- the yara-python module: OpenSSL 3.5.10, linked into our own build of the module. libyara uses
  it for the hash functions and the PE signature checks.
- the bundled Python: OpenSSL 3.5.10, built into Python.
- ClamAV 1.5.5: OpenSSL 3.5.9, built into the official ClamAV build from Cisco Talos.

All of these are built in, so there is no separate OpenSSL library file in the AppImage.
3.5 is a supported OpenSSL release line. Linux Guard's own code does not use OpenSSL and does
not open network connections itself: signature downloads go through ClamAV's `freshclam` and
Python's own TLS.

When OpenSSL publishes a security fix in the 3.5 line, I rebuild the yara-python module with it
(`build-yara-openssl3.sh`) and ship a new Linux Guard release. For the copies inside Python and
ClamAV, I move to a newer upstream build of Python or ClamAV when one comes out with the fix.
