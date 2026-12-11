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
