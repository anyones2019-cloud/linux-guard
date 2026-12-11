**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.7 HITS THE STREETS!**
*Three editions in one: this is the first release since 1.0.4, so the paper carries the news of
1.0.5 and 1.0.6 as well - schedules, USB sticks, a master password, ufw, a new penguin knight, five
desktops put through their paces, and now a one-line installer, an update notice, a tray icon and a build fit for Ubuntu 22.04.*

**NEW IN 1.0.7**

**ONE LINE, ONE LINUX GUARD - THE INSTALLER ARRIVES!**
No more hunting through the Releases page. Paste one line in a terminal:

    curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh

The script fetches the newest `Linux-Guard-x86_64.AppImage` and the release's `SHA256SUMS`,
checks the one against the other with `sha256sum -c` and, only if they agree, runs the AppImage's
own `install` (menu entry, desktop shortcut, `linux-guard` command, timers). A wrong checksum
means nothing is installed. No root needed, plain POSIX `sh`, curl or wget. On a system where
FUSE is missing it tries again with `APPIMAGE_EXTRACT_AND_RUN=1`. `LG_BASE=/some/folder sh
install.sh` installs from a local folder, for testing.

**"NEW EDITION AVAILABLE!" - LINUX GUARD TELLS YOU WHEN THERE IS A NEWER ONE!**
Once a day, and at most once per start, Linux Guard asks GitHub (the public `releases/latest` page,
no account and no token) whether a newer release is out. If there is, the window shows a banner,
"Linux Guard X.Y.Z is out", with **Update now**, **What's new** and **Later**; `linux-guard status`
prints a line about it; and one desktop notification per new version tells you, no more. **Update
now** (or `linux-guard self-update`) downloads the new AppImage and `SHA256SUMS` to a temporary
folder, checks them with `sha256sum -c`, then runs the new AppImage's own `install`, exactly what the
installer does. Settings and quarantine are kept, and a wrong checksum installs nothing. The master
password is asked first. `linux-guard self-update --check` only looks. Offline, rate-limited or with
no release, the check stays silent, and it runs in the background, so the window never waits for it
(the AppImageHub test start is offline and unaffected). Switch it off with
`linux-guard settings update-check off` or in Settings.

**A KNIGHT IN THE TRAY - LINUX GUARD SITS BY THE CLOCK!**
A tray icon with the penguin knight shows the state: a green dot for protected, blue for an update
available, orange for signatures out of date, red for a threat in quarantine. Click it to open or
raise the window. Right-click: Open Linux Guard, Quick scan, Update signatures, Downloads watch
on/off (asks for the master password if one is set), Update available (when there is one) and Quit
tray. Closing the window minimises it to the tray (a setting, on by default when a tray exists). An
XDG autostart entry starts the tray at login (`linux-guard tray`); `install` adds it, `uninstall`
removes it, and Settings or `linux-guard settings tray-autostart off` turn it off. It works where
the desktop offers a tray: i3 (i3bar's tray, XEmbed), Sway and Hyprland (waybar's `tray` module,
StatusNotifierItem), KDE, XFCE, MATE, Cinnamon, and GNOME with the AppIndicator extension. With no
tray at all (plain GNOME, Fedora's default) Linux Guard skips it quietly and the window behaves as
before.

**THE WINDOW STOPS SHAKING!**
During a full scan the line that shows the file being scanned grew and shrank with every path. That made the
whole content wider than the window, a sideways scroll bar appeared and disappeared, and the content jumped
about - it looked as if the window was shaking. That line is now a label that never asks for the width of its
text: long paths are shortened in the middle ("/home/david/.../file.bin"), the full path is in the tooltip, and
progress text is drawn at most about ten times a second (the newest one always appears). The results table no
longer widens its first column to fit long paths either.

**COLOURS TO MATCH YOUR DESKTOP!**
Linux Guard now follows the desktop's light or dark mode and its accent colour: the Qt colour scheme, the
desktop portal, GNOME/Budgie/Cinnamon settings, GTK's settings.ini (also written by nwg-look), xsettingsd and
KDE's kdeglobals are all read, and where the GTK theme has readable colour definitions its background, text and
selection colours are used. Settings has **Colours** (System / Light / Dark) and **Accent colour** (System, the
nine libadwaita accents, three neon accents, or a #rrggbb code), System being the default. The green, amber, red
and grey status texts are chosen per mode - bright on dark backgrounds, deep on light ones - and pushed until
they reach WCAG AA contrast (4.5:1) against the real background; if the accent is nearly the same hue as a
status colour, that status colour moves to another hue. The "Linux Guard X is out" banner uses the accent too.

**SCHEDULED SCANS, WHERE YOU CAN SEE THEM!**
The main page now has a "Scheduled scans:" line ("Weekly full scan, Mon 12:30" or "No scheduled scan - Set one")
and a **Schedule...** button that jumps to the **Scheduled scans** group, which is now at the top of Settings.
There are two separate schedules, one for the quick scan and one for the full scan, so a daily quick scan and a
weekly full scan can both run. `linux-guard schedule ... --type full` sets the full one.

**THE INSTALLER CAN USE THE PARTS!**
If the single AppImage cannot be downloaded, `install.sh` now fetches the parts LG.part0 to LG.part3 of the same
release, checks each one against `SHA256SUMS`, joins them and checks the joined AppImage before installing.
`LG_PARTS=1` forces the parts. At the end it offers to start Linux Guard.

**UBUNTU 22.04 GETS ITS GUARD AT LAST!**
The YARA module inside the AppImage had been built on a very new system and asked for glibc 2.38,
so on Ubuntu 22.04 (glibc 2.35) and Linux Mint 21 the YARA rules could not load: "version
`GLIBC_2.38' not found". It is now built on Ubuntu 22.04 itself (`tools/build-yara-u2204.sh`, in
a container or with bubblewrap, no root), and nothing in the AppImage needs a glibc newer than 2.34.
To keep it that way, `build-appimage.sh` now stops when any bundled file, or the AppImage runtime,
needs a glibc newer than 2.35 (`tools/check-glibc.py`). Checked on Ubuntu 22.04 and 24.04,
Debian 12 and 13, Fedora, Arch, openSUSE Tumbleweed and Linux Mint 22.

**FROM 1.0.6 (NEVER RELEASED ON ITS OWN)**

**UFW JOINS THE FORCE - UBUNTU, DEBIAN, ARCH AND CACHYOS COVERED!**
The firewall card and `firewall status` now know ufw as well as firewalld. The status is read
without a password: `systemctl is-active ufw`, `ENABLED=yes` in `/etc/ufw/ufw.conf` and the
default policies in `/etc/default/ufw`. A ufw that is already active with
"deny (incoming), allow (outgoing), disabled (routed)" shows as **ufw active and hardened**, and
Linux Guard leaves it alone. Otherwise "Harden firewall" runs `ufw default deny incoming`,
`ufw default allow outgoing` and `ufw enable` in one go, after saving what was there, and
"Undo" puts the saved defaults and on/off state back. With neither firewalld nor ufw (a bare
Debian), the card says **Not installed** and shows the command that installs one, such as
`sudo apt install ufw`. The status line no longer prints "standard (zone None)".

**NO MORE PASSWORD WINDOWS JUST TO LOOK!**
On Fedora i3 and Sway and EndeavourOS KDE, merely opening the window brought up the polkit
password box again and again ("System policy prevents changing the firewall configuration"),
because each refresh asked firewalld questions that its polkit policy guards. Now Linux Guard asks
systemd whether firewalld is running, then checks quietly with `pkcheck` (never interactive)
whether firewalld would answer without a password. If it would not, it asks nothing more and the
card says **firewalld running (details need admin)**, never "Not running". An "Authorization
failed" from `firewall-cmd` is caught and not repeated. A password is asked only when you press
Harden or Undo, once per action, with one pkexec helper doing every step. If the desktop has no
polkit agent, you are told the exact terminal command to run instead (`linux-guard firewall harden`).

**THE PENGUIN SHOWS HIS FACE AT LAST!**
The window icon is now built from every size of the penguin the AppImage carries (16 to 512
pixels) instead of the `.DirIcon` link, set for the whole application, and the Wayland app id is
set to `io.github.anyones2019_cloud.LinuxGuard`, so i3, Sway, Hyprland and docks show the knight
instead of a blank. Notifications carry the penguin and the name "Linux Guard" too, instead of the
generic shield.

**SMALL WINDOWS NO LONGER COME UNSTUCK!**
In a small window (a tiling window manager at scale 2 gave it about 1024x544) the buttons came out
blank and the tabs sat on top of them. The window now scrolls instead, has a sensible minimum size,
and a long line in the Quarantine tab that made it 900 pixels wide now wraps. Checked at 800x500
and 1024x544.

**ONE DISC, ONE ANNOUNCEMENT!**
"Disc found (sr0)" popped up at every log-in on Debian, and again on Sway whenever the window was
opened. Linux Guard now remembers which drives and discs it has announced (device plus UUID or
label, in its state folder) and only speaks up again for a different disc, or for the same one
after it was taken out and put back.

**ALSO IN THIS EDITION**
- `install` adds a `linux-guard` command in `~/.local/bin`, so rofi, wofi and dmenu find it, and
  "the password window could not open" messages can name it. Uninstall removes it. A file of that
  name that Linux Guard did not write is left alone. After an update, it is added once if the
  AppImage sits in `~/Applications` or Gear Lever's folder.
- On GNOME the desktop shortcut is marked trusted (`gio set ... metadata::trusted true`), so
  Ubuntu no longer shows a gear with a red X until you choose "Allow Launching". XFCE gets its
  matching checksum mark.
- Turning on the Downloads watch creates `~/Downloads` when a fresh install has none, and the
  Activity log names the watched folder instead of the AppImage path.
- The desktop-portal Qt theme is used only when `org.freedesktop.portal.Desktop` really answers on
  D-Bus; on i3, Sway and minimal systems Qt no longer prints qt.qpa portal warnings.
- `gui-check --size WxH` checks the layout of a small window; the distro smoke test now checks the
  window icon, two small window sizes and `firewall status`, and covers Debian 13.
- Kept from 1.0.5: after an update, if the Downloads watch was on, the USB/disc scan is switched
  on the first time the new version starts.

**FROM 1.0.5 (NEVER RELEASED ON ITS OWN)**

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
- New install, one line (checks the download against `SHA256SUMS` before it installs anything):
  `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`
  Or by hand: download `Linux-Guard-x86_64.AppImage`, then
  `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade from 1.0.4 or older: "Update" in Gear Lever, or run the one-liner or `install` again. The
  first start of the new version switches on the USB/disc scan (if the Downloads watch was on),
  swaps in the new icon and adds the `linux-guard` command.
- Check the download against `SHA256SUMS`. Only one AppImage is attached; it carries no virus
  signatures, they download on the first scan.
- The source code of the GPL components is attached as before. The X11 helper libraries are
  MIT-licensed Debian 11 builds, listed in `THIRD-PARTY-NOTICES.md`.
