- The app ID is now `io.github.anyones2019_cloud.LinuxGuard`. In 1.0.3 it was
  `io.github.anyones2019-cloud.LinuxGuard`, and AppStream warns about the hyphen in that name,
  which can stop the app being listed on AppImageHub. The menu entry, the desktop shortcut and
  the icon now use the new ID as their file name. Nothing else changes for you.
- When you start 1.0.4, it looks for a menu entry, desktop shortcut or icon left by an older
  version (`linux-guard.desktop`, `linux-guard.png`) and moves it to the new name, so you do not
  end up with two "Linux Guard" items in the menu. Uninstall removes both the new and the old
  names. Menu entries made by Gear Lever are left alone.

