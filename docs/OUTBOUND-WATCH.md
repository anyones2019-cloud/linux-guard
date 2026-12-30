# Outbound Watch and Outbound Control

Outbound Watch shows which programs on your computer connect to other computers and which destinations
they use. Outbound Control is an optional switch that lets you stop chosen programs from connecting out.
Viewing connections, watching them and looking up IP addresses do not need administrator rights.

Open Linux Guard and choose the **Outbound Watch** tab, or right-click the tray icon and choose **Outbound Watch**.

## See current connections

```bash
linux-guard outbound list
```

Connections are grouped by program. Each line shows the remote IP address and port, the protocol (TCP or UDP),
the PID and, when available, the destination's name. **PID** means "process ID": the number Linux gives to a
running process. An **IP address** identifies a computer on a network; a **port** identifies the service on that
computer (443 is usually secure web traffic).

- Without administrator rights you see only your own programs. Running the command as root shows every user,
  including system services. Run normal settings changes as your own user, not with `sudo`.
- `--no-dns` skips name lookups. `--include-local` also shows connections between programs on this computer.
- `--json` prints output that other programs can read.

**Reverse DNS** asks the network which name is registered for an IP address. Big services often use generic names,
and several websites can share one address. Linux Guard therefore also looks up the addresses of names on its
own lists and marks those matches as **"same address as"**. Such a match is a hint, not proof of which website
the program chose.

## All programs

The **All programs** view covers every program seen connecting out, not only games. Each entry has a friendly
name, an icon when one is available, a short explanation of what the program is, and a category.
Names and icons come from `.desktop` app-menu files, Flatpak or Snap information when possible.

| Category | What appears there |
|---|---|
| System updates | rpm-ostree, bootc, DNF, PackageKit, ujust, topgrade, firmware updates (fwupd), Flatpak updates and other package managers. Shown as **Linux system update/upgrade**. Recognised connections to distribution update servers carry the same label. |
| Game launchers | Steam, Heroic, Lutris, the RSI Launcher, the EA app, GOG Galaxy, Bottles, Faugus, itch and other launchers. Their games are listed underneath them. |
| Games | Games and VR programs. |
| Game companions & tools | Programs that work alongside games, such as GameGlass Hub, SC Cockpit Suite and LUG Helper. |
| Steam compatibility tools | ProtonPlus and ProtonUp-Qt, which download Proton/Wine versions for running Windows games. They use Valve's Proton, which is not Proton VPN or Proton Mail. |
| VR tools | Scripts that start, stop or build VR software, such as Start Pimax VR or Monado-build. Listed under the VR program they belong to. |
| Cloud storage | MEGA, Dropbox, Nextcloud, ownCloud, Insync, Google Drive, OneDrive, pCloud, Proton Drive, rclone and Syncthing (peer-to-peer sync). Includes KDE's kio-gdrive and GNOME's gvfsd-google. For rclone, the remote type is shown when the command reveals it. |
| Flatpak apps | Identified by Flatpak app ID, for example `com.brave.Browser`. |
| Snap apps | Identified by the Snap package name. |
| AppImages | Shown with the `.AppImage` file name. |
| Browsers | Web browsers installed directly on Linux. |
| Native apps | Other programs installed directly on Linux. |
| Background services | System and user services, named after their systemd service. |
| Containers | Programs inside toolbox, distrobox, Podman and other containers. |
| Wine/Proton programs | Windows programs that are not identified as games. |
| Unknown programs | Connections whose program has already closed or cannot be identified. |

The window groups programs by category. Use the category menu or the search box to filter.
The lists, the details below them and desktop notifications show each program's own icon, taken from the
programs installed on this computer: app-menu entries, Flatpak, Snap, AppImage, Steam, Heroic, Lutris and Wine.
If a program has no icon of its own, Linux Guard uses an icon from your desktop theme or a general category icon.
Linux Guard does not download icons or include other companies' logos.
**NEW / never seen before** marks a program connecting out that the watch has not recorded yet.
Games and Flatpaks that are installed but have not connected are listed without that badge.

```bash
linux-guard outbound programs --category browsers
```

Use `--search TEXT` to find a name, for example `linux-guard outbound programs --search brave`.

Proton VPN is described as a VPN app from Proton AG; Proton Mail and Proton Bridge are email apps from Proton AG.
These are separate from Valve's Proton, which runs Windows games.

## Games

Open **Outbound Watch → Games**, or run:

```bash
linux-guard outbound games
```

Each game shows its store or source and its current connections. Linux Guard looks for:

- **Steam**, including Proton games (Windows games run through Proton), and Flatpak Steam.
- **Heroic**, with its Epic, GOG and Amazon libraries, and Legendary and Nile.
- **Lutris**, **Faugus**, **Bottles**, the **itch.io** app and plain Wine prefixes (the folders Wine uses as a Windows drive).
- **Star Citizen**: the RSI Launcher and `StarCitizen.exe`, for example in `~/Games/star-citizen`.
- **GOG**: GOG Galaxy under Wine, Heroic's GOG library, Minigalaxy and standalone GOG Linux installers.
- **EA**: the EA app (`EADesktop.exe`) and `EABackgroundService.exe` under Wine, Lutris, Bottles, Faugus or Steam.
  EA games show the EA app as their launcher.
- Other launchers such as Ubisoft Connect and Battle.net.
- **VR** programs, tagged **VR**: SteamVR titles, Monado/OpenXR, WayVR, ALVR, vorpX and Pimax services.
- Standalone games in `~/Games`, `/opt` and `/usr/games`, AppImages, itch.io-style folders,
  hand-installed games, and games listed in the app menu with a Game category.
- Windows `.exe` games started directly with Wine or Proton.

### Launchers, companions and VR tools

The Games view also lists launchers, with their games underneath. Several app-menu shortcuts for the same
launcher or game are shown as one entry. Linux Guard matches them by the command they run, the window class
they name, or their name.

At the end of the Games view is **Game companions & tools**. GameGlass Hub, SC Cockpit Suite and LUG Helper are
**Game companion** programs linked to Star Citizen. ProtonPlus and ProtonUp-Qt are **Steam compatibility tools**: they download
Proton/Wine versions for running Windows games (Valve's Proton, not Proton VPN or Proton Mail).
VR scripts are labelled **VR tools** and placed under Monado, Pimax or the matching VR program.

Known anti-cheat programs, redistributables (extra software games need), uninstallers and crash reporters
are not listed as separate games. When a helper is running and Linux Guard knows which game it belongs to,
its connections are counted as that game's connections.

If a running program connects out and looks like a game that the scan missed, it is added to the list.
If Linux Guard still misses one, press **Add game…** and choose the game's program file, or run:

```bash
linux-guard outbound add-game "/home/you/Downloads/MyGame.AppImage" --name "My Game"
```

Put quotation marks around paths that contain spaces. `linux-guard outbound remove-game ID` removes a game
you added; use the ID shown by the games list. This does not delete the game itself.

## Choose what a program may do

Select a program in either view. The dropdown shows that program's current mode; to change it, choose another mode and press **Set mode**. The same modes apply to every program
and every game. In the terminal:

```bash
linux-guard outbound set "Star Citizen" blocked
```

| Mode | Command word | Meaning |
|---|---|---|
| Granted | `granted` | Always allowed. New connections are recorded quietly. |
| Blocked | `blocked` | Outgoing connections are stopped while Outbound Control is on. |
| Auto / watch | `watch` | Allowed. New destinations are recorded and you get a notification. |
| Always ask | `ask` | **Not available yet.** The choice cannot be selected and nothing changes. |

New programs start in **Auto / watch**. System updaters and core services (DNS, networking and time
synchronisation) start as **Granted**. If you try to block one of them, Linux Guard warns you first, and in the
terminal you must confirm (or add `--yes`). **Use default**, or `default` in the terminal, restores the default.

### Read the Mode column
The **Mode** column always starts with the program's actual mode. Extra information is in brackets:

| Shown in Mode | Meaning |
|---|---|
| **Auto / watch (default)** | You have not chosen a mode. The program is allowed online; new destinations are logged and you are alerted about them. |
| **Auto / watch (quiet: browser)** | The browser is allowed online and its new destinations are logged; you are only alerted about known tracking servers. |
| **Granted (system updater)** | Allowed because the program installs Linux, firmware or app updates. |
| **Granted (core service)** | Allowed because the core service provides networking, website-name lookups or the correct time. |
| **Granted (Linux Guard itself, can't be blocked)** | Linux Guard is always allowed so it can update itself and check addresses. |
| **Blocked (enforced)** | Outbound Control is on, and outgoing connections are refused immediately. |
| **Blocked (not enforced — Outbound Control is off)** | The block is saved, but the program can still connect online until you turn on Outbound Control. |
| **Always ask (coming soon)** | Not available yet. |

If Outbound Control is installed but has stopped, blocked entries say **Blocked (not enforced — Outbound Control is not running)**.
Granted is green, Auto / watch is blue and Blocked is red. Hover over a Mode entry, or select the program and
read the **Mode:** line in the details pane, for a one-sentence explanation.
`linux-guard outbound list`, `linux-guard outbound programs` and `linux-guard outbound games` show the same
mode names, and notifications include the explanation. The window keeps your selected program when the list refreshes.

### Browsers, assistant apps and Linux Guard itself
Before blocking any web browser, or the Grok Bot or Cursor desktop app, Linux Guard asks:
> Blocking Brave will also cut off web apps you're using in it — including your chat with Ada. Block anyway?

The window and notification actions show a confirmation dialog, with **No** selected first. The terminal asks
you to type `y` or `yes`; add `--yes` to skip that question. For example:

```bash
linux-guard outbound set flatpak:com.brave.Browser blocked --yes
```

`--yes` means skip the confirmation question. Unblocking a program needs no extra confirmation.
Linux Guard itself is always allowed and cannot be blocked. This includes ClamAV signature updates
(`freshclam`), rfxn and YARA Forge updates, RDAP and RIPEstat address lookups, and Linux Guard's own updater.
The root helper leaves these processes out of blocking rules, including when they share a control group with a
blocked program. Browsers or other programs that you open from Linux Guard still follow their own settings.

**Always ask** would show a question such as "Allow this program to connect to this host?" with Allow once,
Allow always and Block. Doing that properly requires the kernel to hold each new connection until you answer
(NFQUEUE). This needs more work and could not be verified in the development environment, so it is the next
step. Use [OpenSnitch](https://github.com/evilsocket/opensnitch) if you want interactive questions now.

## Turn blocking on

You can save your choices before turning control on; they are applied when it starts.
Press **Turn on Outbound Control...** or run this as your normal user:

```bash
linux-guard outbound control on
```

Linux Guard asks for your administrator password once (through `pkexec` or `sudo`). It copies a small helper
to `/usr/local/libexec/linux-guard-outbound` and starts the system service
`linux-guard-outbound-control.service`, which also starts after a reboot. The helper uses **nftables**, the
Linux firewall system, and creates only its own table, `inet linux_guard_outbound`.
On Fedora Kinoite and Bazzite this needs no additional system packages (rpm-ostree layering) when nftables is
already present: `/usr/local` is writable there.

The helper uses the `nft` command when it is installed. Bazzite usually does not include that command, so
Linux Guard then uses the system Python (`/usr/bin/python3`) and its nftables library to apply the same rules.
Both ways keep the same 15-second expiry, fail-open behaviour and full undo.
If you installed the root helper with an earlier version of this test branch, turn Outbound Control off and on
again to install the updated helper.

The helper controls the programs of the user who turned it on. It does not control programs running as root
or as another user.

To check its state:

```bash
linux-guard outbound control status
```

To read Linux Guard's firewall rules, with or without the `nft` command:

```bash
linux-guard outbound control rules
```

This only reads the rules. Linux Guard asks for your root password through `pkexec` or `sudo`; running the
installed `linux-guard` with `sudo` in front also works. Add `--json` for output other programs can read.

### How blocking works, and its limits

- Blocked traffic is rejected immediately so the program does not wait for a timeout. TCP connections are
  reset; other traffic gets an ICMP (IPv4) or ICMPv6 (IPv6) "administratively prohibited" answer. This applies
  to both the `nft` command and the nftables library.
- The helper checks running programs about once a second.
- If a Linux control group (the group of processes that belongs to an app or service) contains only blocked
  programs, the whole group is blocked immediately.
- If the group also contains other programs, only the blocked program's network ports are blocked.
  In that shared case, the first packets of a new connection can get through before the next check.
- Connections within this computer (loopback) remain allowed.
- DNS lookups are usually made by a system service, so a blocked program may still look up a name even though
  it cannot connect itself.

## Turn blocking off

Press **Turn off Outbound Control** or run:

```bash
linux-guard outbound control off
```

This one action deletes all Outbound Control firewall rules, stops and disables the helper service, and removes
the helper. It does not change other firewall rules. Your saved choices are kept in case you turn it on again.
If the helper is not running, Linux Guard asks for your administrator password to remove what is left.
Uninstalling Linux Guard also removes Outbound Control.

If needed, remove it by hand:

```bash
sudo systemctl disable --now linux-guard-outbound-control.service
```

```bash
sudo nft delete table inet linux_guard_outbound
```

If the `nft` command is not installed, as on a normal Bazzite system, delete the table with this command instead:

```bash
sudo /usr/bin/python3 -I -c 'import nftables; rc, out, err = nftables.Nftables().cmd("delete table inet linux_guard_outbound"); print(err, end=""); raise SystemExit(0 if rc == 0 else 1)'
```

```bash
sudo rm -f /etc/systemd/system/linux-guard-outbound-control.service
```

```bash
sudo rm -rf /usr/local/libexec/linux-guard-outbound /var/lib/linux-guard-outbound
```

```bash
sudo systemctl daemon-reload
```

The second command says the table does not exist if it has already been removed; that is fine.

### If the helper stops

Outbound Control **fails open**: if the helper crashes, is stopped or freezes, connections work normally.
The service removes its rules when it stops, and every blocking rule expires by itself after 15 seconds unless
the helper renews it. A crashed helper is not restarted automatically. Run
`linux-guard outbound control on` to turn it on again.

## Watch in the background

To watch in the current terminal (stop with Ctrl+C):

```bash
linux-guard outbound watch
```

Linux Guard turns the background watch on automatically when you install it with `install`,
`install-desktop` or `install.sh`, and the first time you open the AppImage. The first start after upgrading
from 1.1.0 also turns it on once. It starts when you log in and only monitors: it does **not** turn on
Outbound Control, which remains off unless you turn it on.

The top of the **Outbound Watch** tab shows whether the background watch is **ON** or **OFF**, with a button to
change it. `linux-guard status` shows the same state together with the state of Outbound Control.
If you turn the background watch off, Linux Guard remembers that choice in
`~/.config/linux-guard/outbound-watch.json`; later upgrades and installs leave it off.

To turn the background service on again:

```bash
linux-guard outbound on
```

It checks every 5 seconds and records the first connection from each program to each destination on this
computer. It announces a destination only the first time that program contacts its organisation or domain.
For example, several Google addresses appear as one line, **Brave -> Google (1e100.net)**.
Further addresses of the same organisation are saved quietly in the log.
Very short connections can start and end
between two checks and be missed.

```bash
linux-guard outbound report
```

`report` shows the saved history. Turn the background watch off with:

```bash
linux-guard outbound off
```

Turning off the watch keeps its history and does not turn off Outbound Control.

### Fewer pop-ups

- **Web browsers** start in **Auto / watch (quiet: browser)** by default. Brave, Firefox, Chrome, Chromium, Vivaldi,
  LibreWolf, Edge, Epiphany (GNOME Web), Falkon, Konqueror and other recognised browsers record new
  destinations without a pop-up. They still warn you about destinations on the telemetry list.
  Grant and Block work as before.
- **Private network / VPN tunnel** addresses, including home networks, link-local addresses and
  Proton VPN's **10.2.0.1**, are recorded without a pop-up.
- Each program sends at most **one notification per minute**. Further new destinations are combined into
  a summary such as **curl contacted 3 new companies**, sent after the minute has passed.

### What a notification tells you

A notification about a new destination is short and in plain English. It names the program, its category and,
for a game, its store, for example **Star Citizen (RSI, Game)**, **Brave Browser (Flatpak app)** or
**rpm-ostree (Linux system update)**. Below that it says in one line what the program is and where it connects.
If the destination is on the known telemetry list, an extra line says so. A final **Mode:** line explains the program's current mode.
The same explanation appears when you select a program or connection in the Outbound Watch tab, and in
`linux-guard outbound report`. For a program that is not connected now, the tab shows its earlier connections.

The destination is shown by its host name when one is known. Otherwise Linux Guard shows the IP address and,
if already saved, the owner or organisation and country from its lookup cache. If that information is not saved
yet, the notification says **looking up…**; the history and details show the result when it arrives.

On desktops that support notification buttons, such as KDE Plasma, the notification offers:

- **Details**: opens a small window with the connection details.
- **Grant**: sets the whole program to Granted, not only this one destination.
- **Block**: sets the whole program to Blocked. If Outbound Control is off, Linux Guard explains that you need to
  turn it on first and changes nothing.
- **Keep watching**: sets the whole program back to Auto / watch.

Grant, Block and Keep watching use the same settings as the Outbound Watch tab, including the master password,
the helper's checks and the warning before blocking a system update or core service.
Clicking the notification itself, or **Details**, opens the Outbound Watch tab at that program and destination.
A summary notification about several connections offers only **Details**, which opens the same tab.

Normal notifications stay on screen for **15 seconds**. Change this in **Settings & help > Notifications**.
Telemetry warnings are urgent and stay until you dismiss them. Notifications also remain in KDE's
notification history. The **Recent alerts** tab in Outbound Watch keeps the last 50 notifications with
their times. The same list is available in a terminal:
On desktops without notification buttons, the same text is shown without buttons.

~~~bash
linux-guard outbound report --recent
~~~

### Notifications about blocked connections
While Outbound Watch is running in the background, or while you run `linux-guard outbound watch`, Linux Guard
shows notifications such as:

> Linux Guard blocked Brave from connecting to Google

The destination is the owner of the address, its host name, or the address itself if neither is known. These notifications also include the program's **Mode:** line.
These notifications also appear in **Recent alerts** and in `linux-guard outbound report --recent`.
Blocked-connection notifications are limited to one per program per minute; further blocked destinations are
combined into a summary. Repeated attempts to the same destination are quiet until you unblock and block the
program again. If no watch is running, the block still works but no notification is shown.

### Allow-list and telemetry list

The allow-list contains known, expected pairs of program and destination, such as Steam with Steam's servers,
Brave updates, Flatpak downloads and distribution update servers. These are recorded without a notification.
It only quietens notifications; it does not let a blocked program connect.

MEGA cloud storage's connections to MEGA's own domains (mega.nz, mega.co.nz and mega.io, and their subdomains)
are on the allow-list. Linux Guard adds these entries once to an allow-list saved by an earlier version, keeping
your own entries. If you remove the new entries afterwards, they are not added again.

See both lists with:

```bash
linux-guard outbound lists
```

Add a pair with:

```bash
linux-guard outbound allow curl example.com
```

The telemetry list (telemetry means data a program sends about its use) is deliberately short and contains only
documented destinations, including ones used by Firefox, Brave and Google Analytics. A connection to one of them
always produces a stronger warning, even for a granted program or an allow-listed pair. A telemetry warning is
not proof of malware; a browser may contact Google Analytics because a website you opened uses it.

## Look up an IP address

Select a connection and press **Look up IP address...**, or run:

```bash
linux-guard outbound lookup 8.8.8.8
```

The lookup shows the reverse DNS name, the owner or organisation, the **ASN** (Autonomous System Number: the
number of the internet network that carries the address), the country if the registry provides it, and whether
the destination is on the telemetry list. It uses public **RDAP** registration data and needs no account or key.
If RDAP does not give an ASN, Linux Guard asks the public RIPEstat service and says so.
If the RDAP record gives a country, Linux Guard shows that country. If it does not, Linux Guard asks RIPEstat's
public geolocation service (MaxMind GeoLite), also without a key, and labels the answer **approximate (RIPEstat)**.
When a CloudFront reverse DNS name contains a well-known airport code, such as lhr82 for London,
Linux Guard also shows a separate **Server location hint**, for example **London (from hostname)**.
This hint comes only from the name and may differ from the approximate country.
The address you look up is sent to those services. Local and private addresses are not sent. The watch, the details pane and the report also look up public IP addresses that have no host name,
using RDAP and, if needed, RIPEstat, and save the answer for seven days. These automatic lookups send the destination address,
not the name of the program. To stop automatic lookups, create an empty file
`~/.config/linux-guard/outbound-no-lookup`; looking up an address yourself still works.
`outbound watch --no-dns` and `outbound report --no-dns` also skip automatic lookups for that run.
The country in a registration record is not necessarily where the server is.

## Master password and Outbound Control

If you set a master password, Linux Guard asks for it before changing Outbound Control, and the root helper
checks it too. The helper copies and its rules are owned by root.
The prompt says, for example, `Linux Guard master password (to turn on Outbound Control):`. This is the separate
password you created for Linux Guard, not your root password.
To set, change or turn off the master password, enter your root password when asked; changing or turning it off
also needs the current master password. After a wrong master password, Linux Guard shows how to recover it.
You can then use the reset link in the password window, the reset button in Settings, or run
`linux-guard lock reset`, then enter your root password to reset the master password.
On Fedora and Bazzite, this is usually the same password you use for sudo.

## Where your data is kept

| File | Contents |
|---|---|
| `~/.local/share/linux-guard/outbound.jsonl` | Recorded new connections (only you can read it) |
| `~/.local/share/linux-guard/state/outbound-seen.json` | Destinations already seen |
| `~/.local/share/linux-guard/state/outbound-programs.json` | Programs already seen |
| `~/.local/share/linux-guard/state/outbound-lookup-cache.json` | Saved owners and countries of destination addresses |
| `~/.local/share/linux-guard/state/outbound-alerts.json` | The last 50 notifications |
| `~/.local/share/linux-guard/state/outbound-blocked-notifications.json` | Timing and summaries for blocked-connection notifications |
| `~/.local/share/linux-guard/state/outbound-notifications.json` | Notification timing and summaries waiting to be sent |
| `~/.config/linux-guard/outbound-watch.json` | Whether the background watch was turned on or off; kept across upgrades |
| `~/.config/linux-guard/outbound-policy.json` | Your mode for each program |
| `~/.config/linux-guard/outbound-games.json` | Games you added yourself |
| `~/.config/linux-guard/outbound-id-aliases.json` | Old and new IDs for programs whose saved choice was moved after shortcuts were merged or renamed |
| `~/.config/linux-guard/outbound-allow.txt` | Allow-list |
| `~/.config/linux-guard/outbound-telemetry.txt` | Telemetry list |

Logs and history stay on your computer. Linux Guard does not read the contents of network connections.

## Testing

`tests/test_outbound.py` tests connection reading, game and program detection, notifications, blocking plans,
IP lookups and the window. Its harmless **Attack-Pattern Test Bench** entry imitates a program that repeatedly
contacts a documentation address (203.0.113.0/24 is reserved for examples) and checks that it is reported once.
It sends no network traffic. When supported, one test loads firewall rules inside a separate, temporary
network namespace, which does not affect this computer's firewall.

**Tested on Bazzite:** on 29 December 2026, commit `07309f8` passed the live tests. See the
[Bazzite test results](OUTBOUND-WATCH-BAZZITE-TEST.md#test-results).

To try the `outbound-watch` branch without changing an installed release, follow the
[Bazzite test plan](OUTBOUND-WATCH-BAZZITE-TEST.md).


## Naming connections that look unknown

Outbound Watch used to show (unknown program) and "The program could not be identified; it may have closed already." when it could not match a socket to a running program.

That happens when:

- the program exits, and the socket stays for a moment in a closing state, often with no process left to inspect;
- the socket belongs to a system service running as root, and a normal user cannot read that process's open files;
- the process list and the socket list are read a moment apart, so a short-lived program is already gone.

Linux Guard now:

- remembers a socket's program for a short time, so a connection seen while the program was open keeps that name after it closes;
- uses the socket's systemd cgroup, which ss can show without root, to name services such as NetworkManager, the Flatpak system helper, rpm-ostree, systemd-resolved and chronyd, and desktop apps such as Flatpak Brave;
- if you choose Identify system connections..., starts an identify-only helper after one administrator password. That helper samples socket owners about every 0.4 seconds and shares only the program name, executable name, cgroup, user id and destination with your user. It does not turn blocking on and does not block system services. If Outbound Control is already running, its helper does the same sampling.
- if a connection still cannot be named, shows System service (root) or Program already closed instead of a bare unknown. A destination hint, for example a shared Fastly or CloudFront address, is labelled possibly and is not treated as the program name.

Some connections can still stay unnamed: a program that was never seen while it was open, when the cgroup does not name it and the identify helper is not running, and sockets that disappear before any sample.
