**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.9 HITS THE STREETS!**

*A short edition: one fix, asked for by a reader on Fedora GNOME. Everything in 1.0.8 (steady scan window, desktop colours, one-page-per-group Settings, separate quick and full schedules, installer parts) is included.*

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

**GET YOUR COPY!**
- New install: `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`,
  or download `Linux-Guard-x86_64.AppImage`, then `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade: the update banner in 1.0.8 ("Update now"), or run the one line or `install` again. Check the download against `SHA256SUMS`.
