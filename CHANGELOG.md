# Changelog

## 1.2.3 - 2026-12-30 (unreleased)

**WHO MADE THAT CONNECTION?** Outbound Watch no longer leaves a bare "(unknown program)" when it can do better.
A connection is often unnamed because the program closed before the list was read, or because the socket belongs to a system service whose files a normal user cannot inspect.
Linux Guard now remembers the program that owned a socket, reads the systemd service or app group from the socket when it can, and can ask the administrator helper to remember the owner while the connection is open.
If the program still cannot be named, the list says "System service (root)" or "Program already closed", and a destination hint is marked "possibly" when the address is shared, such as Fastly or CloudFront.
The button "Identify system connections..." asks for the administrator password once and does not turn blocking on.

## 1.2.2 - 2026-12-29

**EXTRA! EXTRA! LINUX GUARD PUTS ITS VERSION NUMBER ON THE FRONT PAGE!**
The main window header shows the version directly under the Linux Guard name as soon as the app opens,
and the window title bar shows it too. The tray tooltip and About page show the same name and version.

**ARCH NEWS WATCH!** On Arch Linux and Arch-based systems, Linux Guard reads the official Arch news feed
once a day and when the app starts. Posts that ask for manual intervention, or that mention a package
installed on this computer, are marked IMPORTANT, and the installed packages are named. A desktop
notification announces new posts. See them with the Arch news tab or `linux-guard arch-news`.
Turn the watch off with `settings arch-news off`. It stays hidden on other systems.

**.PACNEW AND .PACSAVE!** On Arch, Linux Guard looks under /etc for .pacnew and .pacsave files that pacman
left after an update, lists each path and date, and tells you when new ones appear. Review and merge them
yourself with `sudo pacdiff` (from the pacman-contrib package). Listing them changes nothing.
See them in the Arch news tab, or run `linux-guard pacnew`.

**SIDE BY SIDE!** Double-click a .pacnew or .pacsave file to compare it with your current settings.
Your current settings are on the left and the new settings from the update are on the right, with
changed lines highlighted, line numbers, scrolling locked together, and a "Show only differences" switch.
The comparison is read-only until you choose **Keep mine**, **Use new**, or **Merge with pacdiff**.
Keep mine and Use new ask you to confirm and keep a timestamped backup. Merge with pacdiff only shows
the command to run. Nothing happens without your click.

**HOOKS ON UPDATE DAY!** The Arch package adds pacman hooks. Before an upgrade, unread IMPORTANT Arch
news is printed with its link. The optional pause, off by default, stops the update only when unread
important news was found, and never when the check is offline or fails. After an update, new .pacnew
and .pacsave files from that update are listed, with a reminder to run `sudo pacdiff`.

## 1.2.1 - 2026-12-29

**EXTRA! EXTRA! EVERY PROGRAM NOW TELLS YOU ITS MODE IN PLAIN ENGLISH!**
The Mode column always names the actual mode, for example **Auto / watch (quiet: browser)** for Brave,
**Granted (system updater)** or **Blocked (not enforced — Outbound Control is off)**!
Green marks Granted, blue marks Auto / watch and red marks Blocked. Tooltips, the details pane and notifications
explain what the mode means, and the terminal lists use the same words.
Select a program and the dropdown already shows its current mode; the selection stays when the list refreshes.

**PLANNED — NOT YET IN THIS VERSION**
- Identify **(unknown program)** entries. Short-lived programs and system-service connections can appear without
  a name, for example a connection to an Amazon CloudFront IPv6 address. A future improvement is to use the
  administrator Outbound Control helper to find out which program made those connections.


## 1.2.0 - 2026-12-29

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.2.0 WATCHES WHO IS CALLING OUT!**

**OUTBOUND WATCH SEES EVERY PROGRAM HEAD FOR THE INTERNET!**
The new Outbound Watch tab shows All programs and Games, with friendly names, icons, plain-English descriptions
and categories. It finds games from Steam, Heroic, Lutris, Faugus, Bottles, GOG, EA, RSI and other places,
and you can add a missing game yourself. A monitor-only background watch now turns on by itself at install or the first start after an upgrade;
switch it off and it stays off! It records new destinations and warns about a short list of documented telemetry
destinations. Notifications tell you in plain English which program is calling and where, with buttons for
Details, Grant, Block and Keep watching. Outbound Control stays off until you turn it on.

**OPTIONAL OUTBOUND CONTROL KEEPS CHOSEN PROGRAMS OFFLINE!**
Choose Granted, Blocked or Auto / watch for each program. System updates and core services are Granted by
default. One switch removes all blocking rules, and if the helper stops, connections work normally.
Always ask is planned for a later version; use OpenSnitch for interactive questions now.
Look up any address with public registration data, without an account.
COUNTRY REVEALED! The details pane now shows the destination's country, with an approximate answer from
RIPEstat when the registry gives none, and a location hint from well-known CloudFront names.
Hover over a connection, or select it, to see the full IPv6 address.
Apps get friendlier descriptions from their installed metadata, and Flatpaks, Snaps and AppImages say what
kind of program they are, for example **Web browser (Flatpak)**.

**GAME LAUNCHERS GET THEIR OWN FRONT PAGE!**
Steam, the RSI Launcher and the other game launchers now have a **Game launchers** category, with their games
listed underneath. Duplicate shortcuts are merged, Wine helpers no longer pretend to be games, and VR scripts
sit with their VR programs. GameGlass Hub and other companions and tools share a **Game companions & tools** group.
ProtonPlus and ProtonUp-Qt are labelled **Steam compatibility tools**. The paper also makes clear which Proton programs run Windows games and which are VPN and email apps from Proton AG!

**OUTBOUND CONTROL WORKS ON BAZZITE WITHOUT THE NFT COMMAND!**
When **nft** is missing, the helper uses the system Python's nftables library, with the same expiring rules and
full undo. Read those rules with `linux-guard outbound control rules`.

**CLOUD STORAGE GETS A PAGE OF ITS OWN!**
The new **Cloud storage** category names MEGA, Dropbox, Nextcloud, ownCloud, Insync, Google Drive, OneDrive,
pCloud, Proton Drive, rclone and Syncthing, including the Google Drive workers used by KDE and GNOME.
MEGA's own servers are listed as expected destinations for MEGA. Your existing allow-list gets these entries once
and keeps your edits!

**EVERY PROGRAM GETS ITS PICTURE IN THE PAPER!**
Lists, details and notifications now show each program's own icon from the files already installed on your
computer: app-menu entries, Flatpaks, Snaps, AppImages, Steam, Heroic, Lutris and Wine!

**MASTER PASSWORD MOVES INTO THE ROOT'S SAFE!**
The master password is now kept in protected, root-owned storage. Enter your root password to set, change,
turn off or reset the master password. After a wrong guess, the next password window has a link to reset it.
An existing master password moves automatically on first start.

**QUIETER WATCHMAN! NO MORE DOZENS OF POP-UPS FROM YOUR WEB BROWSER!**
Linux Guard now announces each organisation or domain only once per program. Web browsers record connections
quietly unless a telemetry destination appears, and private network or VPN tunnel addresses never raise a pop-up.
Each program sends no more than one notification a minute!
POP-UPS STAY LONG ENOUGH TO READ! Normal alerts last 15 seconds, adjustable in Settings, and telemetry warnings
stay until dismissed. Click an alert to open its entry, or read the last 50 under **Recent alerts**.

**BLOCKED PROGRAMS GET THE BAD NEWS AT ONCE!**
Outbound Control now rejects blocked connections instead of silently dropping them: TCP connections are reset,
and other traffic receives an ICMP or ICMPv6 refusal, with either firewall method.
**READ WHO WAS STOPPED!** Linux Guard announces blocked connections, at most once a minute per program with
a summary, and keeps those announcements in **Recent alerts**.

**MIND THE CHAT! LINUX GUARD ASKS BEFORE BLOCKING YOUR BROWSER!**
Blocking a web browser, Grok Bot or Cursor now asks for confirmation in the window, in notifications and in the
terminal (`--yes` skips the terminal question). Linux Guard's own connections and updates are always allowed.

**CLEAR AS DAY! THE PASSWORD PROMPT SAYS WHAT IT NEEDS!**
The terminal and the window now name each protected action in plain English. Only after a wrong master password
does Linux Guard show how to reset it with the root password.

**Tested on Bazzite:** On 29 December 2026, commit `07309f8` passed live tests of Outbound Watch, games, the GUI,
IP lookup, notifications, master-password reset, blocking and unblocking with libnftables, fail-open and removal.
See [Bazzite test results](docs/OUTBOUND-WATCH-BAZZITE-TEST.md#test-results).

## 1.1.0 - 2026-12-27

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.1.0 HITS THE STREETS WITH PACKAGE GUARD!**

**PACKAGE GUARD CHECKS YOUR PACKAGES BEFORE THEY CHECK YOU!**
Package Guard reads AUR build recipes (PKGBUILD and .install files) in the caches of yay, paru, pikaur, aura and
trizen, and warns in plain English about downloads that run straight away, hidden (base64) code, Tor .onion
addresses, secret-stealing tricks, reverse shells, start-up tricks and look-alike names of AUR helpers.
It also audits installed Flatpak apps (host, home, ~/.ssh access, the Flatpak sandbox-escape permission) and
Snap packages (classic confinement and risky interfaces). Nothing is built, installed or changed.

**HARMLESS ATTACK-PATTERN TEST BENCH!**
A new test bench checks Package Guard against harmless mock copies of these patterns, and checks that a clean
recipe raises no false alarm.

## 1.0.11 - 2026-12-17

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.11 HITS THE STREETS!**

*A short edition: the scan window stays steady on every desktop, including Budgie. Everything in 1.0.10 (the
"Update now" fix) and earlier is included.*

**THE WINDOW STOPS STRETCHING AND JUMPING DURING SCANS!**
A reader on an HP mini PC with Fedora Budgie saw the window stretch again while a scan was running, even on the
latest version. The 1.0.8 fix still holds: the line that shows the file being scanned never asks for the width of
its text, long paths are shortened in the middle ("/home/david/.../file.bin"), and the full path is in the
tooltip, so long file paths no longer widen the window or the buttons.
There was a second cause, up at the top of the window. When signatures had never been refreshed successfully, the
"Virus signatures" card had no "Last refresh" line. The first successful refresh added that line, the card grew
by one line (about 17 pixels), and every button and the scan area below jumped down - it looked as if the window
was stretching. The card now always shows the "Last refresh" line, saying "not yet" until the first successful
refresh, so the cards keep the same height before, during and after a scan. Quick scans and full scans were both
checked, and a new test guards it.

## 1.0.10 - 2026-12-15

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.10 HITS THE STREETS!**

*A short edition: one fix, asked for by a reader on a Dell with Fedora 45 GNOME. Everything in 1.0.9 (the GNOME top-bar tray icon) and 1.0.8 is included.*

**"UPDATE NOW" NO LONGER SLAMMED BY A 403!**
Some readers pressed **Update now** and were told "Could not reach GitHub (HTTP 403)". The culprit was GitHub's
rate limit: a computer with no GitHub account may only ask GitHub's release list (the API) 60 times an hour,
and a busy connection can use that up. Now Linux Guard does not give up at the first refusal:
- If the API says 403 or 429, it asks the public releases page (`github.com/.../releases/latest`) instead, which
  is not counted against that limit, and reads the newest version from where that page points.
- If that fails too, it uses the release the update banner already found earlier, because the downloads do not use the API.
- If GitHub really is limiting requests, the message now says so in plain words ("GitHub is limiting requests from
  this internet connection for now ... wait about an hour and try again, or install the new version by hand")
  instead of a bare "HTTP 403".
- Downloads are tried up to three times, with a short wait, when GitHub answers 403, 429, 500, 502, 503 or 504
  or the connection drops.

## 1.0.9 - 2026-12-12

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.9 HITS THE STREETS!**

**GNOME'S MISSING TRAY - FIXED WITHOUT A TERMINAL!**
Stock GNOME (Fedora Workstation and friends) hides every tray icon unless the "AppIndicator and
KStatusNotifierItem Support" extension is on. Until now that meant typing `dnf install ...`,
`gnome-extensions enable ...` and logging out. Now Linux Guard looks after it:
- It notices GNOME (`XDG_CURRENT_DESKTOP` / `DESKTOP_SESSION`) and whether AppIndicator is installed and enabled
  (`appindicatorsupport@rgcjonas.gmail.com` or Ubuntu's `ubuntu-appindicators@ubuntu.com`).
- Installed but switched off? Linux Guard switches it on, quietly, at the next start (also at login, from the tray autostart).
- Not installed? A small banner on the main page says "GNOME hides top-bar tray icons by default." with one button,
  **Enable top-bar tray icon**. It picks the package manager (dnf, apt-get, pacman, zypper, or rpm-ostree on Silverblue
  and other immutable systems), installs `gnome-shell-extension-appindicator` through the ordinary password window
  (pkexec, no terminal), enables it and says: "Done - log out and log back in once to see the tray icon in your
  top bar" (restart the computer on immutable systems). **Not now** hides the banner for good.
- Nothing changes on other desktops, and the banner never shows where a tray already exists.

## 1.0.8 - 2026-12-11

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.8 HITS THE STREETS!**

*1.0.7 was never released on its own; 1.0.8 carries everything from it plus the news below.*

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
and a **Schedule...** button that jumps to the **Scheduled scans** group, which is now its own page in Settings.
There are two separate schedules, one for the quick scan and one for the full scan, so a daily quick scan and a
weekly full scan can both run. `linux-guard schedule ... --type full` sets the full one.

**THE INSTALLER CAN USE THE PARTS!**
If the single AppImage cannot be downloaded, `install.sh` now fetches the parts LG.part0 to LG.part3 of the same
release, checks each one against `SHA256SUMS`, joins them and checks the joined AppImage before installing.
`LG_PARTS=1` forces the parts. At the end it offers to start Linux Guard.

**SETTINGS, ONE GROUP PER PAGE!**
Settings & help now has a list of groups on the left - Scanning, Scheduled scans, Protection, Updates,
Tray & startup, Appearance, Security, About - and one page on the right for the chosen group. Each page fits
without scrolling at the usual window size. The action buttons above the tabs are in four columns instead of
three, so the tabs below get more room and the whole window no longer scrolls.

**SCHEDULED SCANS, IN PLAIN ENGLISH!**
The Scheduled scans page has two cards side by side, **Quick scan** and **Full scan**, each with an On switch
and one sentence: "Every [day/week/month/year] on [Monday] at [12:30]". Only the fields that make sense are
shown (no day for daily, a day of the month for monthly, a date for yearly). Under each card: the next run,
and a note that a missed scan runs when the computer next starts. Changes are saved with **Save settings**.

**GET YOUR COPY!**
- New install: `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`,
  or download `Linux-Guard-x86_64.AppImage`, then `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade from 1.0.7: run the one line or `install` again.
- Check the download against `SHA256SUMS`.

## 1.0.7 - 2026-12-10

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.7 HITS THE STREETS!**

*This is the first release since 1.0.4. The detailed news of 1.0.5 and 1.0.6, which were never
released on their own, is in the two editions below; the headlines:*
- 1.0.5: scheduled scans (daily to yearly), automatic scans of USB drives, cards and discs, an
  optional master password, a window that opens on minimal systems (bundled libxkbcommon-x11 and
  libxcb-cursor), the armoured penguin knight icon, a "Report a bug" button.
- 1.0.6: ufw support next to firewalld, no password windows just to look at the firewall status, the
  penguin in the window and notifications, small windows that scroll, one announcement per disc,
  a `linux-guard` command, trusted desktop shortcut on GNOME.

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

**UBUNTU 22.04 GETS ITS GUARD AT LAST!**
The YARA module inside the AppImage had been built on a very new system and asked for glibc 2.38,
so on Ubuntu 22.04 (glibc 2.35) and Linux Mint 21 the YARA rules could not load: "version
`GLIBC_2.38' not found". It is now built on Ubuntu 22.04 itself (`tools/build-yara-u2204.sh`, in
a container or with bubblewrap, no root), and nothing in the AppImage needs a glibc newer than 2.34.
To keep it that way, `build-appimage.sh` now stops when any bundled file, or the AppImage runtime,
needs a glibc newer than 2.35 (`tools/check-glibc.py`). Checked on Ubuntu 22.04 and 24.04,
Debian 12 and 13, Fedora, Arch, openSUSE Tumbleweed and Linux Mint 22.

**ALSO IN THIS EDITION**
- New commands `self-update [--check]` and `tray`; new settings `update-check`, `tray-minimize`
  and `tray-autostart`; `LG_NO_UPDATE_CHECK=1` and `LG_NO_TRAY=1` for scripts and tests.
- `tools/check-glibc.py` (the glibc check on its own, for a folder, a file or an AppImage) and the
  unit tests for `install.sh` and for the check.
- `build-appimage.sh` accepts `LG_RUNTIME_FILE=...` (a downloaded `runtime-x86_64`) when
  appimagetool cannot download the runtime itself.

**GET YOUR COPY!**
- New install: the one line above, or download `Linux-Guard-x86_64.AppImage`, then
  `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade: "Update" in Gear Lever, or run the one line or `install` again.
- Check the download against `SHA256SUMS`.

## 1.0.6 - 2026-12-10

**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.6 HITS THE STREETS!**
*Five desktops put it through its paces in real VMs - Fedora i3 and Sway, CachyOS Hyprland,
Ubuntu GNOME, Debian XFCE and EndeavourOS KDE - and every complaint was taken down by the editor.*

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

**GET YOUR COPY!**
- New install: download `Linux-Guard-x86_64.AppImage`, then
  `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade: "Update" in Gear Lever, or download the new file and run `install` again (that also
  adds the `linux-guard` command and trusts the desktop shortcut).
- Check the download against `SHA256SUMS`. Only one AppImage is attached; it carries no virus
  signatures, they download on the first scan.

## 1.0.5 - 2026-12-09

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
