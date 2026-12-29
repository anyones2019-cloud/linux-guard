# Linux Guard

## ⬇️ [Download Linux Guard (AppImage)](https://github.com/anyones2019-cloud/linux-guard/releases/latest/download/Linux-Guard-x86_64.AppImage)

This link always gets the newest version. After it downloads, right-click the file, open
**Properties**, tick **Allow executing file as program** (or **Executable**), then double-click it.

Prefer the terminal? This one line downloads and installs it for you:

```bash
curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh
```

Linux Guard is a small desktop program for scanning for malware on Linux. It puts a window
and a few command line tools around the ClamAV scanner, watches your Downloads folder, checks
attachments in mail stored on your computer, and can switch the firewall (firewalld or ufw) to a
stricter setting.

It is one AppImage. Nothing has to be installed with a package manager, so it works on
immutable systems such as Fedora Kinoite and Bazzite. I wrote it for my own laptop (Fedora
Kinoite, KDE Plasma, Wayland), so that is the system it has been tested on most.

Linux Guard is not made by, or endorsed by, Cisco, Cisco Talos, R-fx Networks or the YARA
authors. ClamAV is a trademark of Cisco.

## What it does

- Scans files and folders with ClamAV. It also loads the Linux Malware Detect signatures into
  ClamAV and applies the YARA Forge "core" rules.
- Refreshes the virus signatures before a scan, if they are older than an hour (you can change
  that or turn it off). If you are offline, or the mirror says "wait", it scans with the
  signatures it already has.
- Watches Downloads (inotify) and scans new files a few seconds after they finish downloading.
- Scans USB drives (USB-A and USB-C), memory cards and CDs/DVDs when you open them.
- Runs scheduled scans: daily, weekly, monthly or yearly, quick or full.
- An optional master password stops other people switching it off or changing its settings.
- Checks email attachments in Thunderbird, KMail and Evolution mail folders.
- Moves detected files to a locked quarantine, cleans zip/tar archives and emails where it can,
  and stops running copies of a detected program (your own processes only).
- Can harden the firewall: firewalld gets a "linux-guard" zone that drops uninvited incoming
  traffic; ufw is set to deny incoming and allow outgoing. This needs your password once and
  can be undone. Reading the firewall status never asks for a password.

It only reads files while scanning. Clean files are never changed, moved or re-saved.

## What it does not do

- No scanner finds everything. ClamAV catches less than the big commercial engines, and new
  malware is not in the signatures yet.
- There is no on-access blocking. Files are checked when they land in Downloads, when a USB
  drive or disc is opened, on a schedule, or when you scan them.
- The master password is stored in a root-owned file, so deleting Linux Guard's settings in your
  home folder does not remove it. Other Linux Guard settings and logs in your home folder can still
  be changed by someone logged in as you, and the master password is no protection against root.
- A USB drive is scanned once it is mounted (opened in Dolphin or the device notifier). Until
  then its files cannot be read by anything, Linux Guard included.
- It cannot stop a DDoS. A flood of traffic fills your internet line before it reaches your
  computer, and only your internet provider can deal with that. The firewall step only makes
  the computer ignore port scans and junk that does arrive.
- No rootkit scanner, and RAR archives are not opened (see "Third-party software" below).
- Folders in /tmp that belong to the system and that only root can open (systemd's private
  folders for services, snap and the like) are skipped. They are listed as one line:
  "N system-private folders skipped (normal)".

## Install

You need an x86_64 Linux system that meets the Requirements below and, for the window, a
desktop session.

### New to Linux? The easy way

1. Open the latest release on the [Releases page](https://github.com/anyones2019-cloud/linux-guard/releases/latest).
2. Download these 6 files into your `Downloads` folder: `LG.part0`, `LG.part1`, `LG.part2`,
   `LG.part3`, `SHA256SUMS` and `install.sh`. Keep them all together in `Downloads`.
3. Open a terminal (Konsole on KDE, Terminal on GNOME) and paste this one line, then press Enter:

   ```bash
   LG_BASE=~/Downloads LG_PARTS=1 sh ~/Downloads/install.sh
   ```

   It checks the files are not damaged, joins the parts into the app and installs it.
   No password is needed.
4. When it asks `Start Linux Guard now? [Y/n]`, press Enter.
5. From then on, just click the **Linux Guard** launcher in your application menu (or the
   desktop shortcut). You do not need the terminal again.

You can delete the 6 files from `Downloads` afterwards; the app has been copied to `~/Applications`.

**One line** (downloads the latest release, checks it against the release's `SHA256SUMS`, then
runs `install`; no root needed):

```bash
curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh
```

If the single AppImage cannot be downloaded, the installer falls back to the parts `LG.part0` ... `LG.part3`
of the same release: it checks each part against `SHA256SUMS`, joins them, checks the joined AppImage and
installs it. `LG_PARTS=1` forces the parts. At the end it asks whether to start Linux Guard
(`LG_LAUNCH=1` / `LG_LAUNCH=0` answers for you).

To test the installer before a release exists, serve a folder with the release files locally:

```bash
cd /path/to/release-assets        # Linux-Guard-x86_64.AppImage, SHA256SUMS, LG.part0..3
python3 -m http.server 8000 --bind 127.0.0.1 &
curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | LG_BASE=http://127.0.0.1:8000 sh
# or, with a local copy of install.sh:  LG_BASE=http://127.0.0.1:8000 sh install.sh
# parts only:  LG_BASE=http://127.0.0.1:8000 LG_PARTS=1 sh install.sh
```

**Or by hand:** download `Linux-Guard-x86_64.AppImage` from the Releases page.

```bash
chmod +x Linux-Guard-x86_64.AppImage
./Linux-Guard-x86_64.AppImage install
```

`install` copies the file to `~/Applications`, adds a menu entry and a `linux-guard` command in
`~/.local/bin` (so rofi, wofi and dmenu find it too), and turns on the update timer and the
USB/disc scan, the monitor-only Outbound Watch (and the scheduled scan, if you have set one). On GNOME and XFCE the desktop
shortcut is marked as trusted, so it starts without "Allow Launching".
After that, open "Linux Guard" from the application menu, or type `linux-guard`.

The first scan downloads the virus signatures (a few hundred MB), so it needs an internet
connection once. Nothing is bundled in the AppImage. The window opens and works offline; it
just has no signatures to scan with until the first download.

If you use Gear Lever, open the AppImage with it instead. Gear Lever moves the file to
`~/AppImages` and makes the menu entry. Linux Guard notices that and does not add a second
entry or copy itself again. Run `~/AppImages/<name> install` once if you also want the
Downloads watch and the update timer; it leaves the file where Gear Lever put it.

KDE Discover does not manage AppImages on Fedora Atomic desktops or Bazzite, so use the
terminal or Gear Lever for installing and updating.

## Colours and theme

Linux Guard follows the desktop's light or dark mode and accent colour. It asks, in this order: the setting
below, `LG_DARK`, the desktop portal (`org.freedesktop.appearance`), Qt's own colour scheme, GNOME-style
gsettings, GTK `settings.ini` (also written by nwg-look and LXAppearance), `xsettingsd`, KDE `kdeglobals`, and
the name of the GTK theme. Background, text and accent colours come from KDE's colour scheme or from the GTK
theme's colour definitions when they can be read; otherwise from Qt's platform palette, otherwise neutral light
or dark colours. Qt cannot draw with a GTK theme engine, so the colours of the theme are followed, not its exact
shapes. The status colours (green, amber, red, grey) are picked per mode and adjusted to WCAG AA contrast
(4.5:1) against the background.

In **Settings & help**: **Colours** = System (default) / Light / Dark, **Accent colour** = System (default),
blue, teal, green, yellow, orange, red, pink, purple, slate, neon pink, neon cyan, neon green. From a terminal:
`linux-guard settings appearance dark`, `linux-guard settings accent neon-cyan`.

## Scheduled scans

The main page shows **Scheduled scans:** with the current schedule and a **Schedule...** button that opens the
**Scheduled scans** page in Settings. There are two independent schedules, one for quick scans and
one for full scans (for example daily quick + weekly full). Command line:
`linux-guard schedule daily --type quick --time 12:30`, `linux-guard schedule weekly --type full --day Mon`,
`linux-guard schedule off` (turns both off; add `--type full` to turn off only the full scan).

## Update notice

Once a day (and at most once per start) Linux Guard asks the public GitHub `releases/latest` API,
without an account or token, whether a newer version exists. If so the window shows a banner with
**Update now**, **What's new** and **Later**, `linux-guard status` prints a line, and you get one
notification per new version. **Update now** and `linux-guard self-update` download the new
AppImage and `SHA256SUMS`, verify them with `sha256sum -c`, then run the new AppImage's `install`;
settings and quarantine are kept. The master password is asked first.
`linux-guard self-update --check` only reports. Offline or rate-limited, nothing is shown and
nothing waits. Turn it off with `linux-guard settings update-check off` (or in Settings, or with
`LG_NO_UPDATE_CHECK=1`). A copy managed by Gear Lever is updated there instead.

## Outbound Watch and Outbound Control

Open the **Outbound Watch** tab or run `linux-guard outbound list` to see which programs connect to other
computers. **All programs** explains and groups every program by category; **Games** shows games under their launchers,
as well as game companions, game tools and VR programs. Viewing and watching need no administrator rights.

- Each program and game can be **Granted**, **Blocked** or **Auto / watch** (the default for new programs).
  System updates and core services are Granted by default.
  Blocking a web browser or the Grok Bot or Cursor app asks for confirmation first, because it can also cut off
  chats with an assistant. Linux Guard's own updates and lookups are always allowed.
- The **Mode** column shows the actual mode, with extra details in brackets, for example
  **Auto / watch (quiet: browser)** or **Blocked (not enforced — Outbound Control is off)**.
  Green means Granted, blue means Auto / watch and red means Blocked. Select a program to read what its mode
  means and to see that mode already chosen in the dropdown. Terminal lists and notifications use the same wording.
- **Always ask** is planned for a later version. For interactive questions, use OpenSnitch.
- Blocking is optional: `linux-guard outbound control on`. Turn it off and remove all its rules with
  `linux-guard outbound control off`. If the helper stops, connections work normally.
  Blocked programs are told immediately that the connection was refused, and Outbound Watch shows a notification,
  at most one per program per minute, which is also saved in **Recent alerts**.
  On Bazzite, where the `nft` command is usually missing, Linux Guard uses the system Python's nftables library.
  See the rules with `linux-guard outbound control rules`.
- The monitor-only background watch turns on automatically when Linux Guard is installed, when the AppImage
  is opened for the first time, and once after upgrading from 1.1.0. Turn it off or on at the top of the
  **Outbound Watch** tab or with `linux-guard outbound off` / `linux-guard outbound on`.
  Linux Guard remembers your choice across upgrades. `linux-guard status` shows both Outbound Watch and
  Outbound Control; Outbound Control stays off unless you turn it on.
- Notifications, the Outbound Watch details and `linux-guard outbound report` explain in plain English which
  program is connecting and where. On KDE and other desktops with notification buttons, you can choose
  **Details**, **Grant**, **Block** or **Keep watching**. For destinations without a host name, Linux Guard
  looks up the owner and country in public registries; see the guide to turn those automatic lookups off.
  New destinations are grouped by organisation or domain, and browsers only notify about telemetry.

**Tested on Bazzite:** Outbound Watch and Outbound Control passed live testing on 29 December 2026
([results](docs/OUTBOUND-WATCH-BAZZITE-TEST.md#test-results)).

Read the [Outbound Watch guide](docs/OUTBOUND-WATCH.md) and the
[Bazzite test plan](docs/OUTBOUND-WATCH-BAZZITE-TEST.md).


## Arch news and .pacnew files

On Arch Linux and Arch-based systems only (Arch, EndeavourOS, Manjaro, CachyOS, Garuda and similar),
Linux Guard can watch the official [Arch Linux news](https://archlinux.org/news/). On other systems
this stays hidden and does nothing.

- Once a day, and when the window starts, it reads https://archlinux.org/feeds/news/.
- A post is marked **IMPORTANT** when it asks for manual intervention, or when it mentions a package
  that is installed on this computer (`pacman -Qq`). The matching installed packages are listed.
- New posts get a desktop notification. Important ones are marked IMPORTANT.
- The **Arch news** tab lists recent posts with the date, title, IMPORTANT badge and matched packages.
  **Open link** opens the selected post.
- Terminal: `linux-guard arch-news` (add `--all` for every saved post).
- Turn it off with `linux-guard settings arch-news off`, or in Settings.

After an update, pacman may leave `*.pacnew` (a new config you should review) or `*.pacsave`
(an old config) instead of overwriting a file you edited. Linux Guard looks under `/etc` without
changing anything, lists the path and date, and notifies you when a new one appears.
Review and merge them yourself:

```bash
sudo pacman -S pacman-contrib
sudo pacdiff
```

Until you choose an action, Linux Guard only lists these files and does not change them.
Terminal: `linux-guard pacnew`, or the same list under `linux-guard arch-news`.

Double-click a `.pacnew` or `.pacsave` in the Arch news tab to open a side-by-side comparison.
The left side is **Your current settings** and the right side is **New settings from the update**
(for a `.pacsave`, the right side is the saved old settings). Changed lines are highlighted,
line numbers are shown, the two sides scroll together, and **Show only differences** hides the
lines that match. The viewer is read-only. If a file cannot be read, **Read with administrator
rights** asks for your password, and only after you click it.

- **Keep mine** removes the `.pacnew` or `.pacsave` after you confirm, and keeps a timestamped backup of it.
- **Use new** replaces your current settings with the new file after you confirm, and keeps a timestamped backup of the old settings.
- **Merge with pacdiff** only shows the command `sudo pacdiff`. It does not run it.

If the files are owned by root, the change is made with the same administrator helper Linux Guard
already uses (`pkexec` in the window). Nothing is changed unless you click a button and confirm.

### Pacman hooks

The Arch package installs two hooks in `/usr/share/libalpm/hooks/`:

- `90-linux-guard-news.hook` runs before an upgrade. It prints unread IMPORTANT Arch news and the link.
  If **Pause updates when there's unread important Arch news** is on (it is off by default), the update
  stops only when such unread news was found. It tells you to mark the news read with
  `linux-guard arch-news --mark-read`, or to turn the setting off. If the computer is offline, or the
  check fails, the update continues.
- `95-linux-guard-pacnew.hook` runs after an install or upgrade. It lists `.pacnew` and `.pacsave`
  files created by that update and tells you to run `sudo pacdiff`. It also tries to show a desktop
  notification for the logged-in user.

The hooks do not merge or delete config files.

## Master password

An optional master password protects changes to Linux Guard's protection and settings. Linux Guard stores only
a salted hash, in the root-owned file `/etc/linux-guard/<your user id>/master-password.json`.
This works on Fedora Kinoite and Bazzite because `/etc` is writable.

Setting, changing, turning off or resetting it requires the computer's root password. Changing it or turning it
off also requires the current master password. The Linux Guard master password is separate from your root
password. If you enter an incorrect master password, Linux Guard shows a hint; you can then click the reset link
in the password window or run `linux-guard lock reset`, then enter your root password.
On Fedora and Bazzite, the root password is usually the same password you use for sudo.

After five wrong master passwords, Linux Guard pauses password attempts for 60 seconds.
An existing master password from an earlier version is moved to protected storage automatically on first start;
enter your root password when asked. If you cancel, the old master password still applies and Linux Guard tries
again next time.

## Tray icon

Linux Guard puts the penguin knight in the system tray when the desktop has one: a coloured dot
shows protected (green), update available (blue), signatures out of date (orange) or a threat in
quarantine (red). Click to open or raise the window; right-click for Open Linux Guard, Outbound Watch, Quick scan,
Update signatures, Downloads watch on/off, Update available and Quit tray. Closing the window
minimises it to the tray (`settings tray-minimize off` to turn that off), and `install` adds an
autostart entry (`linux-guard tray`) that `uninstall` removes (`settings tray-autostart off`).

- **i3**: i3bar shows it through its XEmbed tray; keep a `tray_output` set on the bar
  (e.g. `tray_output primary`).
- **Sway and Hyprland**: waybar's `tray` module hosts it (it is in waybar's default `modules-right`).
- **KDE, XFCE, MATE, Cinnamon**: their panels host it.
- **GNOME** has no tray by default: install the "AppIndicator and KStatusNotifierItem Support"
  extension (Ubuntu ships it enabled). Without any tray Linux Guard skips it quietly.

## Upgrade

- With Gear Lever or AppImageUpdate: the AppImage carries its update information (GitHub
  Releases, zsync), so "Update" in Gear Lever downloads only what changed.
- By hand: download the new AppImage, make it executable and run `./Linux-Guard-x86_64.AppImage install`.
- Upgrading from 1.1.0 turns on the monitor-only Outbound Watch once, unless you previously turned it off.
  It does not turn on Outbound Control.
- After an update the new icon replaces the old one in your icon folder the first time the new
  version starts. KDE's panel and menu may keep showing the old picture until you log out and
  in again. With Gear Lever the menu icon is Gear Lever's copy, and it changes when Gear Lever
  updates the app.
  The old copy is replaced, and your signatures, settings and quarantine are kept.

Check the version with `Linux-Guard-x86_64.AppImage status` or `... version`.

## Uninstall

Run Uninstall inside the app first, before deleting the AppImage (in the window: "Uninstall...";
in a terminal: `Linux-Guard-x86_64.AppImage uninstall`). It:

- stops and removes the Downloads watch, the Outbound Watch background service and the update timer,
- turns off Outbound Control and removes its helper and firewall rules (the protected master password
  is kept; turn it off before uninstalling if you do not want to keep it),
- removes the menu entry and desktop icon,
- removes the `linux-guard` command from `~/.local/bin`,
- puts the firewall back: firewalld gets its previous default zone and the "linux-guard" zone is
  deleted; ufw gets its previous defaults (asks for your password; if that fails it prints the
  commands to run yourself).

Options for the terminal command:

- `--remove-app` also deletes the installed AppImage file.
- `--purge` also deletes signatures, settings, the log and the quarantine. Files that are still
  in quarantine are deleted with it.
- `--keep-firewall` leaves the firewall alone.
- `--yes` skips the question.

If you delete the AppImage (for example in Gear Lever) without running Uninstall, the leftover
background services do nothing and do not fail (they check that the file exists). The firewall
stays as it was; to put it back by hand:

```bash
sudo firewall-cmd --set-default-zone=FedoraWorkstation
sudo firewall-cmd --permanent --delete-zone=linux-guard
sudo rm -f /etc/sysctl.d/90-linux-guard.conf
sudo firewall-cmd --reload
```

Use `public` instead of `FedoraWorkstation` if your system does not have that zone. To remove
the leftover services:

```bash
systemctl --user disable --now linux-guard-watch.service linux-guard-update.timer
rm -f ~/.config/systemd/user/linux-guard-*
rm -rf ~/.local/share/linux-guard ~/.config/linux-guard
```

## What happens when something is found

1. Scanning only reads files.
2. If a running program of yours uses the file, it is stopped (SIGTERM, then SIGKILL). Programs
   owned by another user, for example root, are only reported. Startup entries that would start
   it again (KDE autostart, systemd user units, crontab) are disabled only after you confirm.
   They are renamed, so this can be undone.
3. The file is moved into `quarantine/<id>/data`. It is XOR-scrambled and has mode 000, so it
   cannot run. A `meta.json` sits next to it.
4. For emails and zip/tar archives, a cleaned copy is made without the infected part. The copy
   is scanned again and only put back if it is clean. The original stays in quarantine.
5. Other infected files cannot be disinfected. They stay in quarantine and are deleted after a
   grace period (7 days by default; immediately, 1, 7, 30 days or never are the choices). You
   can restore a false alarm from the Quarantine tab until then.

YARA-only matches are called "suspicious". By default they only produce a warning and are never
deleted automatically.

Everything is written to a log (`log` on the command line, or the Activity tab).

## Commands

Without a command the AppImage opens the window.

```
scan [paths] [--report-only] [--no-yara] [--no-update]
quick [--no-update]            Downloads and the places malware hides to start itself
full [--no-update]             your home folder (caches and Steam game libraries are skipped)
update [--quiet] [--auto]      refresh signatures now
watch on|off|status
email [--full] [--client X] [--no-update]
quarantine list|restore ID|delete ID|purge|delete-all|clear-false
firewall harden [--steam-lan]|status|undo|check
outbound [list|watch|report|games|programs|lookup]   see Outbound Watch
outbound on|off|status         background watch for new outgoing connections
outbound control on|off|status optional blocking of outgoing connections
checkup [--no-update]
startup, test, status, log, gui, menu, version
settings [key value]           e.g. settings update-interval 120, settings scan-update off,
                               settings update-check off, tray-minimize off, tray-autostart off
schedule [off|daily|weekly|monthly|yearly] [--type quick|full] [--time HH:MM] [--day Mon]
media on|off|status|scan, media usb on|off, media disc on|off, media type quick|full
updates on|off|status          the 6-hourly signature update timer
self-update [--check]          download, verify and install the newest release
tray                           run only the tray icon (what the autostart entry starts)
lock set|change|off|status|reset   master password (changes and reset: enter your root password)
report-bug [--no-browser]      open the bug report form and print the details to paste
install, install-desktop, uninstall [--purge] [--remove-app] [--keep-firewall] [--yes]
```

Data is in `~/.local/share/linux-guard/` (signatures, quarantine, log, state). Settings are in
`~/.config/linux-guard/config.json`.

## Reporting a bug

Press "Report a bug..." in the window, or run `Linux-Guard-x86_64.AppImage report-bug`. It
opens the bug report form on GitHub (you need a GitHub account) and copies the version, system
and status details the form asks for, with your home folder shown as `~`. Please look through
it before you post. Security problems should be reported privately, see `SECURITY.md`.

## Signature updates

`freshclam` is used for the ClamAV signatures, so the usual ClamAV mirror rules apply. Linux
Guard only refreshes before a scan when the last good refresh is older than the interval
(default 60 minutes), makes a single attempt, and backs off for 30 minutes after a failure and
for 6 hours after the mirror answers with a rate limit. Linux Malware Detect signatures come from
cdn.rfxn.com (sha256 checked) and the YARA Forge rules from their GitHub release. The timer
runs `update --auto` every 6 hours; it follows the same rules.

## Email

`settings email auto|thunderbird|kmail|evolution|none`

- Thunderbird `Mail/` folders (local and POP) can be cleaned. Close Thunderbird first, because
  mbox files are rewritten. A backup goes to quarantine and the `.msf` index is removed so
  Thunderbird rebuilds it.
- Thunderbird `ImapMail/` is a copy of mail on the server, so it is report-only.
- KMail `local-mail` maildirs can be cleaned. The Akonadi cache is report-only.
- Evolution local maildirs can be cleaned. Its IMAP cache is report-only.
- Flatpak and Snap locations of Thunderbird and KMail are covered.
- Webmail stays on the provider's servers. Attachments you save go to Downloads, which the
  watch scans.

## Firewall

Linux Guard works with firewalld (Fedora, openSUSE) and ufw (Ubuntu, Debian, Mint, Arch,
CachyOS). If a system has neither, the status says so and shows the command that installs one
(for example `sudo apt install ufw`).

`firewall status`, `status` and the window only read: `systemctl is-active`, ufw's own files
(`/etc/ufw/ufw.conf`, `/etc/default/ufw`) and unprivileged `firewall-cmd` queries. Before asking
firewalld anything, Linux Guard checks quietly with `pkcheck` that polkit would not want a
password; if it would (for example under i3 or Sway), the status says "firewalld running (details
need admin)" instead of showing a password window.

`firewall harden` and `firewall undo` ask for your password once (one pkexec window, or sudo in
a terminal) and do all their steps in one go. If the desktop has no polkit agent, you are told
which command to run in a terminal instead.

**ufw:** `ufw default deny incoming`, `ufw default allow outgoing`, `ufw enable`. The previous
defaults and on/off state are saved and `firewall undo` puts them back. If ufw is already active
and hardened (you set it up yourself), Linux Guard says so and changes nothing.

**firewalld:** `firewall harden`

- creates a `linux-guard` zone with target DROP;
- keeps dhcpv6-client and mdns, and KDE Connect if `~/.config/kdeconnect` exists;
- allows Steam Remote Play only with `--steam-lan`;
- limits ping replies and keeps the ICMPv6 messages IPv6 needs;
- logs dropped unicast packets;
- writes `/etc/sysctl.d/90-linux-guard.conf` (syncookies, no redirects, no source routing,
  ignore broadcast pings);
- makes the zone the default and moves active NetworkManager connections that had an explicit
  zone into it.

It remembers the previous default zone, log setting, connection zones and kernel values.
`firewall undo` (and Uninstall) puts them back and deletes the zone. If the previous zone was
never recorded (a very early install), it falls back to `FedoraWorkstation`, then `public`.

Outgoing traffic is not touched, so games, Steam and the web keep working. `firewall check`
tests that a few common hosts can still be reached.

## Requirements

- x86_64 with glibc 2.34 or newer and the libstdc++ from GCC 11 or newer. That is Ubuntu 22.04,
  Debian 12, Fedora 35 and anything newer. Ubuntu 20.04 and Debian 11 are too old.
- The usual desktop libraries on the host (OpenGL, fontconfig, DBus); any normal desktop
  install has them. libxkbcommon(-x11) and the xcb-util libraries come with the AppImage for
  systems that lack them.
- FUSE support for AppImages (the `fusermount` helper and `/dev/fuse`, present on normal desktop
  installs), or run with `APPIMAGE_EXTRACT_AND_RUN=1`.
- For the window: a Wayland or X11 session. Wayland is used when available. The window always
  uses Qt's Fusion style and follows your dark or light setting, whatever Qt theme tools
  (Kvantum, qt5ct, qt6ct, Breeze, Adwaita) the desktop uses, so it looks the same everywhere.
- Optional: firewalld or ufw, and polkit (`pkexec`), for the firewall step; systemd user services for
  the Downloads watch, the update timer, the scheduled scan and the USB/disc scan.
- About 1 GB of RAM while scanning (ClamAV loads its signatures each time, 10 to 20 seconds).

## Third-party software

Linux Guard (GPL-2.0-only) runs these programs. They keep their own licences, the texts are in
`licenses/` and inside the AppImage under `usr/share/licenses/linux-guard/`.

- ClamAV 1.5.5, official Linux build from Cisco Talos (GPL-2.0, with several bundled
  libraries; see `licenses/clamav/`). The UnRAR library that ClamAV can use for RAR archives
  is not included, because its licence is not free software.
- PySide6 and Qt 6.12.1 (used here under the GPL-2.0-only option of their licence).
- Python 3.12 (python-build-standalone) and yara-python 4.5.4 with YARA 4.5.4 (BSD-3-Clause).
  The yara-python module is our own build with OpenSSL 3.5.10 (Apache-2.0) linked in.
- libxkbcommon 1.0.3 and xcb-util 0.4 libraries (MIT/X11), Debian 11 builds, used only when
  the system has none of its own (see `licenses/x11-fallback-libs/`).
- Linux Malware Detect signatures (GPL-2.0) and YARA Forge rules are downloaded when you
  update. They are not part of the AppImage.

See `THIRD-PARTY-NOTICES.md`, `CREDITS.md` and `SOURCE-OFFER.md`. The matching source code of
the GPL components is attached to every release.

## Build and test

- `./build-appimage.sh` builds the AppImage. `BUNDLE_DB=0` builds without signatures (this is
  what is published). `LG_GH_OWNER=yourname` sets the GitHub account used in the update
  information. It needs `appimagetool` and, for the `.zsync` file, `zsyncmake`.
  The build stops if any file inside needs a glibc newer than 2.35 (Ubuntu 22.04):
  `tools/check-glibc.py [--max 2.35] FOLDER|FILE|AppImage` does that check on its own.
- The YARA module (`vendor/`, OpenSSL 3.5.10 linked in) must be built on Ubuntu 22.04, not on
  the machine you happen to use: a module built on a newer system needs a newer glibc and does not
  load on Ubuntu 22.04. `tools/build-yara-u2204.sh` does it for you (podman, docker, or bubblewrap
  without root, in an Ubuntu 22.04 root filesystem) and runs `build-yara-openssl3.sh` inside.
- `install.sh` is the one-line installer (see Install). `LG_BASE=/some/folder sh install.sh`
  installs from a local folder that holds `Linux-Guard-x86_64.AppImage` and `SHA256SUMS`.
- `tests/run-tests.sh` runs the tests against the real ClamAV engine. The only "malware" used
  is the EICAR test string, and it is built when the tests run, never stored in the repository.
- New feature tests: `work/python/bin/python3 tests/test_outbound.py` and
  `work/python/bin/python3 tests/test_lock.py`.
- `./test-outbound-run.sh` tries Outbound Watch beside an installed version.
- `./dev-run.sh <command>` runs from source with a throw-away HOME.
- `tools/distro-smoke.sh [AppImage] [distro ...]` starts the AppImage on Ubuntu 22.04 and 24.04,
  Debian 12, Fedora, Arch, openSUSE Tumbleweed, Linux Mint 22 and Alpine (podman, docker, or
  bubblewrap without root) and checks the version, status, an EICAR scan and the window under
  common theme settings. The "Distro test" GitHub workflow runs the same checks on every release
  tag. Alpine is expected to fail: it uses musl, and the AppImage needs glibc.

## No warranty

This program is free software under the GNU General Public License, version 2 only, with the
OpenSSL linking exception (the wording is at the end of `LICENSE`). The exception is there
because the YARA module is linked with OpenSSL 3.5, and the OpenSSL licence is not compatible
with GPL-2.0 on its own.
It comes with no warranty of any kind. See `LICENSE`. Quarantine and delete actions can remove files
you wanted to keep; check the quarantine before the grace period ends.

## Support

<!-- Donations are switched OFF until the accounts exist. To switch on: remove this comment marker and the
     closing one, fill in the links, fill in DONATE_URLS in src/linuxguard/common.py and uncomment
     .github/FUNDING.yml.
If Linux Guard is useful to you, you can support its development:

- Ko-fi: https://ko-fi.com/YOUR-KOFI-NAME
- GitHub Sponsors: https://github.com/sponsors/YOUR-GITHUB-SPONSORS-NAME
-->

## Credits

Built by David Watters with help from an AI assistant (Ada). David tests and maintains it.

ClamAV is by Cisco Talos, Linux
Malware Detect by R-fx Networks (Ryan MacDonald), YARA by VirusTotal and the YARA authors.
More in `CREDITS.md`.

Security issues: see `SECURITY.md`.
