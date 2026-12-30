**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.2.3 NAMES THE MYSTERY CONNECTIONS!**

All the news since 1.2.1, in one edition.

- **Who made that connection?** Outbound Watch no longer leaves a bare "(unknown program)" when it can do better. It remembers the program that owned a socket, and it can read the systemd service or app group of the socket. If the program still cannot be named, the list says "System service (root)" or "Program already closed". A destination hint for a shared address, such as Fastly or CloudFront, is marked "possibly".
- **Identify system connections...** On the Outbound Watch tab, this button asks for the administrator password once, so Linux Guard can remember short-lived programs and system services. It does not turn blocking on, and it does not block system services.
- **Version, right where you look:** as soon as the window opens, the version sits under the big Linux Guard name. The title bar shows the name and version too.
- **Arch news watch:** on Arch Linux and Arch-based systems, Linux Guard reads the official Arch news. Posts that ask for manual intervention, or that name a package installed on this computer, are marked **IMPORTANT**. A desktop notification tells you about new posts. See them in the **Arch news** tab or with `linux-guard arch-news`. This stays hidden on other systems.
- **.pacnew and .pacsave:** after an update, Linux Guard lists the `.pacnew` and `.pacsave` files pacman left under `/etc`, with the path and date, and tells you when new ones appear.
- **Side by side:** double-click one of those files to compare it with your current settings. Your current settings are on the left, the new settings from the update are on the right, changed lines are highlighted, line numbers are shown, both sides scroll together, and **Show only differences** hides matching lines. **Keep mine** and **Use new** ask you to confirm and keep a timestamped backup. **Merge with pacdiff** only shows `sudo pacdiff`. Nothing changes unless you click and confirm.
- **Automatic pacman hooks:** the Arch package, **Linux Guard Sentinel**, installs pacman hooks. Before an upgrade, unread important Arch news is printed with its link. An optional pause, off by default, stops the update only when that unread important news was found, and never when the check is offline or fails. After an update, the new `.pacnew` and `.pacsave` files from that update are listed, with a reminder to run `sudo pacdiff`.
- **Linux Guard Sentinel — the Arch edition:** install the Arch package with `sudo pacman -U` once it is attached to this release.

**GET YOUR COPY!** Download the AppImage below. On Arch, use the Linux Guard Sentinel package when it is attached.
