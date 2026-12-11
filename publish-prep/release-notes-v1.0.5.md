**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.5 HITS THE STREETS!**

**SCANS NOW KEEP THEIR OWN APPOINTMENTS!**
Scheduled scans: daily, weekly, monthly (the 1st) or yearly (1 January), quick or full, at the
time you pick. Settings > "Scheduled scan", or `schedule weekly --type full --time 19:00 --day Sun`
(`schedule off` stops it). It is a systemd user timer, so a laptop that was off runs the missed
scan soon after it starts, and you get a notification when a scan starts and when it finishes.

**NO STRANGER SWITCHES OFF THIS GUARD!**
Optional master password. Once set, it is asked before the Downloads watch, the automatic
updates, the scheduled scan or the USB/disc scan are turned off or changed, before the firewall
hardening is undone, before any setting changes, before a file comes out of quarantine and
before uninstall. Set it in Settings > "Master password" or with `lock set`; `lock change`,
`lock off` and `lock status` do what they say. Only a salted scrypt hash is stored, five wrong
tries mean a one-minute pause, and `lock reset` ("Forgot it...") removes it with the computer's
administrator password. Plain truth: it stops other people switching protection off through
Linux Guard; someone logged in as you could still delete its settings in a terminal, and it is
no defence against root.

**USB STICKS FRISKED AT THE DOOR - USB-A AND USB-C ALIKE!**
USB drives, card readers and SD cards are scanned as soon as they are opened (mounted). Quick
scan by default (top of the drive plus three folder levels, up to 20,000 files), or full with
`media type full`. Threats go to quarantine like any other file. `media usb on|off`,
`media scan` (scan what is plugged in now), `media status`. A small user service
(`linux-guard-media`) watches the mount table, so no root and no udev rule are needed.

**EVERY DISC IN THE DRAWER GETS THE ONCE-OVER!**
CDs and DVDs are scanned when they are mounted, the same way. Discs are read-only, so a threat
on a disc is reported, not moved. `media disc on|off`. A drive that is plugged in but not
opened gets one notification saying it will be checked when you open it. After an update, if the
Downloads watch was on, the USB/disc scan is switched on by itself the first time 1.0.5 starts.

**WINDOW OPENS ON THE BAREST MACHINES - APPIMAGEHUB SATISFIED!**
The window failed to open on minimal systems without libxkbcommon-x11 or libxcb-cursor (that
is what stopped the AppImageHub test). The AppImage now carries those small X11 helper libraries
(Debian 11 builds, MIT/X11 licence) and loads them only when the system has none of its own.

**A KNIGHT IN SHINING ARMOUR TAKES THE WATCH!**
New icon: an armoured penguin knight with a sword and a blue check shield, in front of a
terminal. It is the AppImage icon, the menu entry and the desktop shortcut, in every size from
16 to 512 pixels. The first start after an update swaps out the old shield icon and clears
KDE's icon cache (the panel may keep the old picture until you log in again).

**SPOTTED A BUG? TELL THE EDITOR!**
"Report a bug..." button in the window, `report-bug` on the command line, and `b` in the text
menu. It opens the bug report form on GitHub and copies the version, system and status details
it asks for, with your home folder shown as `~`. The repository now has issue forms for bugs
and feature requests, and security reports are pointed to private reporting.

**SAME SMART SUIT ON EVERY DESKTOP!**
The window always uses Qt's built-in Fusion style and follows your dark or light preference
(desktop portal, GNOME, GTK_THEME, KDE colour scheme). Style or theme settings the AppImage
does not ship (Adwaita, kvantum, breeze, qt5ct, qt6ct, gnome, kde) fall back to Fusion without
warnings. The gtk3 platform theme is now included for GNOME-like desktops with GTK 3.

**ALSO IN THIS EDITION**
- `updates on|off|status` turns the 6-hourly signature update timer on or off (also a checkbox
  in Settings).
- `--version` prints the version; `gui-check` opens the window for a few seconds (for tests).
- The window icon is set again when running from the AppImage (the start script pointed at a
  file name that did not exist).
- `tools/distro-smoke.sh` and a GitHub Actions workflow start the AppImage on Ubuntu 22.04 and
  24.04, Debian 12, Fedora, Arch, openSUSE Tumbleweed, Linux Mint 22 and Alpine, with the
  theme checks above.

**GET YOUR COPY!**
- New install: download `Linux-Guard-x86_64.AppImage`, then
  `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
  `install` also turns on the USB/disc scan.
- Upgrade: "Update" in Gear Lever, or download the new file and run `install` again. If the
  Downloads watch was on, the USB/disc scan is switched on by itself the first time 1.0.5
  starts. Otherwise run `media on` (or tick the boxes in Settings and save).
- Check the download against `SHA256SUMS`. Only one AppImage is attached; it carries no virus
  signatures, they download on the first scan.
- The source code of the GPL components is attached as before. The new X11 helper libraries are
  MIT-licensed Debian 11 builds, listed in `THIRD-PARTY-NOTICES.md`.
