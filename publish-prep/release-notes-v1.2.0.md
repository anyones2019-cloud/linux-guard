**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.2.0 WATCHES WHO IS CALLING OUT!**

*Read all about the new Outbound Watch and Outbound Control! Everything in 1.1.0 (Package Guard) and earlier is included.*

**OUTBOUND WATCH SEES EVERY PROGRAM HEAD FOR THE INTERNET!**
- The new **Outbound Watch** tab shows **All programs** and **Games**, with friendly names, the programs' own icons, plain-English descriptions and categories.
- **Games** are found from Steam, Heroic, Lutris, Faugus, Bottles, GOG, EA, RSI and other places, and you can add a missing one yourself.
- **Game launchers** have their own category, with their games listed underneath. **Game companions & tools** gathers VR tools and gaming helpers separately.
- **Cloud storage** is a new category for MEGA, Dropbox, Nextcloud, Google Drive, OneDrive, rclone and others.
- A monitor-only background watch turns on when you install or upgrade. You can turn it off, and it stays off. In a terminal, use `linux-guard outbound list`, `linux-guard outbound watch` and `linux-guard outbound report`.

**WHO OWNS THAT ADDRESS? LOOK IT UP!**
**Look up IP address...** or `linux-guard outbound lookup` finds out who owns an address and its country from public RDAP records, with an approximate country from RIPEstat when the registry gives none. Well-known CloudFront names add a server location hint, and the details pane shows the full IPv6 address.

**CHOOSE WHO GETS OUT THE DOOR!**
Outbound Control is **off until you turn it on**. Set each program or game to **Granted** (allowed), **Blocked** (stopped) or **Auto / watch** (allowed, and you hear about new destinations). Blocked programs are refused immediately instead of being left waiting. Linux Guard asks before blocking a web browser or the Grok Bot or Cursor app, so you don't cut off your own chat by accident. Its own updates and lookups are always allowed.
- **Fail-open:** every blocking rule expires after 15 seconds unless Linux Guard's helper renews it. If the helper stops, your programs can connect normally again.
- **Off switch:** press **Turn off Outbound Control** or run `linux-guard outbound control off`. This removes the helper and all its firewall rules and keeps your saved choices.
- **Works on Bazzite:** where the `nft` command is missing, Linux Guard uses the system's nftables library (libnftables). No extra system packages are needed when that library is present.
- **Tested on Bazzite:** on 29 December 2026, the release candidate (`07309f8`) passed live tests, including blocking Brave and Albion Online, unblocking, fail-open, resetting the master password and turning control off. Later changes after that test were checked with automated tests.

**MASTER PASSWORD MOVES INTO THE ROOT'S SAFE!**
The optional master password now keeps its salted hash in root-protected storage, so deleting Linux Guard's settings in your home folder no longer removes it. An existing master password moves automatically. The prompts say in plain English which action needs the password. If you forget it, `linux-guard lock reset` removes it after you enter your root password.

**QUIETER NEWS AND LONGER ALERTS!**
Notifications are grouped by company or domain, with at most one per program per minute for new destinations and a separate limit for blocked connections. Web browsers stay quiet unless they contact a known telemetry destination, and private network or VPN addresses don't raise pop-ups. Normal notifications stay for 15 seconds (you can change this in Settings), telemetry warnings stay until dismissed, and all of them remain in KDE's notification history. Click a notification to open the matching entry, or read the last 50 in **Recent alerts** or with `linux-guard outbound report --recent`.

Read the full guide: https://github.com/anyones2019-cloud/linux-guard/blob/main/docs/OUTBOUND-WATCH.md

**GET YOUR COPY!**
- **New install:** press **Download Linux Guard (AppImage)** on the project's main page. Right-click the downloaded file, open **Properties**, tick **Allow executing file as program**, then double-click it. Or open a terminal and run this one line, which downloads Linux Guard, checks the download and installs it:
  `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`
- **Update:** open Linux Guard and press **Update now** when the update banner appears, or run the same one line again. To install a downloaded file by hand, run `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install` in the Downloads folder (`chmod +x` makes the file allowed to run).
- **Check the download:** `sha256sum -c SHA256SUMS --ignore-missing`, run in the folder where you saved the AppImage and `SHA256SUMS`, checks that the file matches.
- If the single AppImage will not download, `LG.part0` to `LG.part3` are the same file in four pieces (`install.sh` joins them for you).
