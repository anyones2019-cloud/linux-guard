# Try Outbound Watch on Bazzite

This plan tests the **outbound-watch** branch without replacing your installed Linux Guard 1.1.0.
Run every command in **Konsole on the Bazzite host**, as your normal user **dwatters**, not inside a toolbox
or distrobox, and not in Steam Gaming Mode. Take one step at a time.

Words used below: **sudo** runs one command with administrator rights. **$HOME** or **~** is your home folder,
**/var/home/dwatters** (usually also shown as **/home/dwatters**). **nft** is the command for the Linux nftables firewall.

The test launcher **test-outbound-run.sh** is made for this test. It reads your real games and keeps separate
test settings in **~/linux-guard-outbound-test-data**. The developer script **dev-run.sh** is intended for the
development environment and uses a different, empty home folder, so it would not find your games.


## A. Get and run the branch

### 1. Check your installed version. Note what it prints.

```bash
linux-guard version
```

### 2. If your installed Linux Guard already has a master password, make a note of this output. Continue as described at the master-password section.

```bash
ls -l ~/.config/linux-guard/master-password.json
```

"No such file or directory" means the installed version has no master password.

### 3. Download the test branch into its own folder. **git clone** copies the project; **-b** chooses the branch (**-b** = branch).

```bash
git clone -b outbound-watch https://github.com/anyones2019-cloud/linux-guard.git ~/linux-guard-outbound-test
```

### 4. Go into that folder. **cd** = change directory.

```bash
cd ~/linux-guard-outbound-test
```

### 5. Show the outgoing connections of the moment.

```bash
./test-outbound-run.sh outbound list
```

### 6. Open the test window. The first start unpacks a separate copy of your installed AppImage to reuse its window libraries; it does not install anything. Leave the window open for the following checks if you like.

```bash
./test-outbound-run.sh gui &
```

The final **&** runs the window in the background, so you can keep using this terminal.

## B. Install the root helper

### 7. Check that nftables is installed. **command -v** shows where a command is.

```bash
command -v nft
```

If this prints nothing, stop and report it. Do not layer packages just for this test.

### 8. Turn Outbound Control on. Linux Guard asks for your administrator password, usually through a **pkexec** password window.

```bash
./test-outbound-run.sh outbound control on
```

### 9. Check that the helper is running.

```bash
./test-outbound-run.sh outbound control status
```

### 10. Show the helper's own firewall table.

```bash
sudo nft list table inet linux_guard_outbound
```

## C. Check games and connections

### 11. Start Steam, the RSI Launcher / Star Citizen, Heroic, a GOG game, the EA app and a VR program, as many as you have installed. Then list the games.

```bash
./test-outbound-run.sh outbound games
```

### 12. In the test window, open **Games** and press **Refresh**. Check the labels **Steam**, **RSI**, **Heroic** or Epic/Amazon, **GOG**, **EA** and **VR**. An EA game should name the EA app as its launcher. If a game is missing, use **Add game…**.

### 13. Open **All programs**. Choose different categories and search for a program. Check names, icons, descriptions and the **NEW / never seen before** badge.

### 14. Filter the same list in the terminal.

```bash
./test-outbound-run.sh outbound programs --category "System updates"
```

### 15. Look up an IP address.

```bash
./test-outbound-run.sh outbound lookup 1.1.1.1
```

You can also select a connection in the window and press **Look up IP address...**.

## Block a real game

### 16. Choose a game shown in the Games list and note its **id**. The example below uses Star Citizen's id. Set it to Blocked:

```bash
./test-outbound-run.sh outbound set rsi:starcitizen blocked
```

### 17. Restart that game. Check that it cannot connect to its online service, while a browser and the other games still can.

### 18. Check that Linux Guard sees the blocked process.

```bash
./test-outbound-run.sh outbound control status
```

### 19. Show the firewall counters. The **counter packets** numbers should increase when the game tries to connect.

```bash
sudo nft list table inet linux_guard_outbound
```

### 20. Allow the game again.

```bash
./test-outbound-run.sh outbound set rsi:starcitizen default
```

## Repeat with a harmless test game

### 21. Make a folder for a pretend game.

```bash
mkdir -p ~/Games/LG-Test-Game
```

### 22. Copy the harmless test program into it.

```bash
cp ~/linux-guard-outbound-test/tests/lg-test-game ~/Games/LG-Test-Game/
```

### 23. Block the pretend game.

```bash
./test-outbound-run.sh outbound set LG-Test-Game blocked
```

### 24. Run it in its own scope, like a desktop app. **systemd-run --user --scope** starts it under your user's service manager. It should print **NOT CONNECTED**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game
```

### 25. Stop it with **Ctrl+C** and allow it again.

```bash
./test-outbound-run.sh outbound set LG-Test-Game default
```

### 26. Run it again. It should print **CONNECTED**. Stop it with **Ctrl+C**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game
```

## Auto / watch notification

### 27. Start watching in the terminal. **--interval 2** checks every 2 seconds. Leave it running.

```bash
./test-outbound-run.sh outbound watch --interval 2
```

### 28. Open a **second Konsole** tab and run the pretend game there. Linux Guard should show a desktop notification, and the first terminal should print the event. KDE's **Do Not Disturb** mode hides notifications.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game
```

### 29. Stop the pretend game in the second tab with **Ctrl+C**. Then stop the watch in the first tab with **Ctrl+C**.

## Fail-open check

### 30. Block the pretend game again.

```bash
./test-outbound-run.sh outbound set LG-Test-Game blocked
```

### 31. Simulate a crash by killing the helper abruptly.

```bash
sudo systemctl kill --signal=SIGKILL linux-guard-outbound-control.service
```

### 32. Confirm that the Linux Guard table is gone. The expected message says that the file or table does not exist.

```bash
sudo nft list table inet linux_guard_outbound
```

### 33. Turn the helper on again for the remaining tests.

```bash
./test-outbound-run.sh outbound control on
```

### 34. Restore the pretend game.

```bash
./test-outbound-run.sh outbound set LG-Test-Game default
```

## Master password

Do this section only if the installed Linux Guard had **no** master password at step 2.
The test launcher deliberately does not move an existing password from version 1.1.0, because version 1.1.0
still reads the old file. When you later install version 1.2.0 normally, its first start moves that password automatically.

Whenever Linux Guard asks you to **Enter your root password**, enter the computer's administrator password.
On Fedora and Bazzite this is usually the same password you use for sudo.

### 35. Set a test master password.

```bash
./test-outbound-run.sh lock set
```

### 36. Check the protected file. It should be owned by **root**, with permissions **-rw-r--r--**.

```bash
ls -l /etc/linux-guard/$(id -u)/
```

### 37. Delete the test launcher's own user configuration folder. This does not delete your installed Linux Guard's settings.

```bash
rm -rf ~/linux-guard-outbound-test-data/config/linux-guard
```

### 38. Check that the master password is still set.

```bash
./test-outbound-run.sh lock status
```

### 39. Try changing an Outbound Control setting and type a wrong master password. The change must be refused.

```bash
./test-outbound-run.sh outbound set LG-Test-Game blocked
```

### 40. Close and reopen the test window, then press **Turn off Outbound Control**. The password window should show **Forgot master password?**. Click that link to reset it, or press **Cancel** and use the terminal in the next step.

### 41. If you did not reset it in the window, reset the master password here. Enter your root password when asked.

```bash
./test-outbound-run.sh lock reset
```

### 42. Check that it was removed.

```bash
./test-outbound-run.sh lock status
```

## D. Turn off and undo everything

### 43. Press **Turn off Outbound Control** in the window, or run:

```bash
./test-outbound-run.sh outbound control off
```

### 44. Confirm that only this helper's table is gone.

```bash
sudo nft list table inet linux_guard_outbound
```

### 45. Close the test window, and make sure any watch or pretend game has been stopped with **Ctrl+C**.

### 46. Check that the helper files were removed.

```bash
ls /usr/local/libexec/linux-guard-outbound /var/lib/linux-guard-outbound /etc/systemd/system/linux-guard-outbound-control.service
```

All three should be reported as not existing. If any remain, use the manual removal commands in [the user guide](OUTBOUND-WATCH.md#turn-blocking-off).

### 47. If you set a test master password and have not reset it, enter your root password to reset it now.

```bash
./test-outbound-run.sh lock reset
```

Skip this reset if you skipped the master-password section.

### 48. Delete the pretend game.

```bash
rm -rf ~/Games/LG-Test-Game
```

### 49. Delete the test settings, logs and unpacked AppImage copy.

```bash
rm -rf ~/linux-guard-outbound-test-data
```

### 50. Leave the downloaded branch folder.

```bash
cd ~
```

### 51. Delete the downloaded branch.

```bash
rm -rf ~/linux-guard-outbound-test
```

### 52. Check that your installed Linux Guard is unchanged.

```bash
linux-guard version
```

## Notes for Bazzite

- **Immutable system:** **/etc** is writable on Bazzite, and **/usr/local** points to a writable location.
  The helper does not need **rpm-ostree** layering or a reboot.
- **nftables and NFQUEUE:** Outbound Control uses nftables cgroup and port rules. It does **not** use NFQUEUE.
  Always ask is not available in this version. If the helper fails to start, check the commands below.
- **SELinux:** Bazzite normally runs SELinux in enforcing mode. The installer runs **restorecon** to give the helper
  files their expected security labels. Keep SELinux enforcing; if something fails, look for denials instead.
- **Steam:** Bazzite normally uses native Steam, whose games are usually in **~/.local/share/Steam** or
  **~/.steam/steam**. Flatpak Steam (**com.valvesoftware.Steam**) keeps its games in
  **~/.var/app/com.valvesoftware.Steam/**. Linux Guard checks both.
- **Firewall:** the helper creates only **inet linux_guard_outbound**. Reloading firewalld should not normally
  remove that separate table; if it does, the helper recreates it within a few seconds.

To see the helper's log:

```bash
sudo journalctl -u linux-guard-outbound-control.service -n 50 --no-pager
```

To check SELinux mode:

```bash
getenforce
```

To look for recent SELinux denials, if the **ausearch** command is available:

```bash
sudo ausearch -m AVC,USER_AVC -ts recent
```

To see which Steam installations you have:

```bash
flatpak list --app --columns=application
```
