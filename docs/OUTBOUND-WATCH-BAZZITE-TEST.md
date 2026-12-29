# Try Outbound Watch on Bazzite

This plan tests the **outbound-watch** branch without replacing your installed Linux Guard 1.1.0.
Run every command in **Konsole on the Bazzite host**, as your normal user **dwatters**, not inside a toolbox
or distrobox, and not in Steam Gaming Mode. Take one step at a time.

Words used below: **sudo** runs one command with administrator rights. **$HOME** or **~** is your home folder,
**/var/home/dwatters** (usually also shown as **/home/dwatters**). **nftables** is the Linux firewall. The **nft** command controls it; Bazzite usually does not include that command, but Linux Guard can use the system's Python library instead.

The test launcher **test-outbound-run.sh** is made for this test. It reads your real games and keeps separate
test settings in **~/linux-guard-outbound-test-data**. The developer script **dev-run.sh** is intended for the
development environment and uses a different, empty home folder, so it would not find your games.

When installed normally, version 1.2.0 automatically turns on the monitor-only background watch.
**The test launcher never installs, starts, stops or changes a background service**, so it leaves your installed
version's services alone. Use the foreground `outbound watch` command in step 27 instead.
A background test service would use the same user service name as an installed Linux Guard and could replace
its settings, so the launcher refuses `outbound on` and `outbound off`.
Steps 52a to 52d check automatic background watching later, only after you install version 1.2.0 normally.

If you downloaded the test branch earlier, run `git -C ~/linux-guard-outbound-test pull` to get the latest test version.


## Test results
**Passed — 29 December 2026, commit `07309f8`, David's Bazzite PC.**

| Test | Result |
|---|---|
| `outbound list`, games, the GUI, IP lookup, watch and notifications | Passed |
| `lock reset` using the root password | Passed |
| `control on` using the libnftables library | Passed |
| Blocking Brave (`flatpak:com.brave.Browser`) | Passed |
| Blocking Albion Online (`steam:761890`) | Passed: 9 processes blocked; the launcher kept showing "Retrying" |
| Unblocking | Passed |
| Fail-open after `sudo systemctl kill linux-guard-outbound-control.service` | Passed: traffic resumed in about 15 seconds |
| `control off` | Passed: the helper and its firewall rules were removed |

During that test, blocking Brave also stopped the assistant chat opened in Brave. Later changes add immediate
rejection instead of silent dropping, blocked-connection notifications, a confirmation before blocking browsers
and assistant apps, protection for Linux Guard's own connections, and clearer master-password prompts.
Those later changes were checked with automated tests.

The password-recovery step below reflects the later changes: the reset link appears after a wrong master
password.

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

### 6a. Check the **Background watch** line at the top of the test window. It shows the existing installed background watch, or **OFF** if there is none. Its button is disabled in this window because the test must not change that service.

## B. Install the root helper

### 7. Check that the system's Python can use nftables. **/usr/bin/python3** is the Python that comes with Linux. **-I** runs it without user add-ons. **-c** runs the short program in quotes.

```bash
/usr/bin/python3 -I -c "import nftables; print('nftables Python library is available')"
```

If it prints **nftables Python library is available**, continue. The **nft** command itself does not need to be
installed. If the library is missing too, stop and report it. Do not layer packages just for this test.

### 8. If you installed the helper from an earlier version of this test branch, first run `./test-outbound-run.sh outbound control off`. Then turn Outbound Control on. Linux Guard asks for your administrator password, usually through a **pkexec** password window.

```bash
./test-outbound-run.sh outbound control on
```

### 9. Check that the helper is running.

```bash
./test-outbound-run.sh outbound control status
```

### 10. Show the helper's own firewall table. Run this as your normal user; Linux Guard asks for your root password and only reads the rules. This works even when the **nft** command is missing.

```bash
./test-outbound-run.sh outbound control rules
```

## C. Check games and connections

### 11. Start Steam, the RSI Launcher / Star Citizen, Heroic, a GOG game, the EA app and a VR program, as many as you have installed. Then list the games.

```bash
./test-outbound-run.sh outbound games
```

### 11a. Check the printed list. Steam, the RSI Launcher and other launchers are labelled **Game launcher**, with their games indented underneath. Steam, RSI Launcher and Albion Online should each appear only once. Anti-cheat programs, redistributables and crash reporters should not appear as separate games. VR scripts such as **Start Pimax VR** are labelled **VR tools** and placed under their VR program. GameGlass Hub, SC Cockpit Suite, LUG Helper, ProtonPlus and ProtonUp-Qt appear at the end under **Game companions & tools**.

### 12. In the test window, open **Games** and press **Refresh**. Check the labels **Steam**, **RSI**, **Heroic** or Epic/Amazon, **GOG**, **EA** and **VR**. An EA game should name the EA app as its launcher. If a game is missing, use **Add game…**.

### 13. Open **All programs**. Choose different categories and search for a program. Check names, icons, descriptions and the **NEW / never seen before** badge. Each program should show its own installed icon, for example MEGA, Steam or the RSI Launcher. Select a program and check that the details show the same icon.

If you use Proton VPN, Proton Mail or Proton Bridge, use the search box to check that their descriptions name them
as VPN or email apps from Proton AG. ProtonPlus and ProtonUp-Qt should explain that they manage Valve's Proton
for Windows games.

If MEGA or another cloud storage program is running, check it in the window by choosing **Cloud storage** in the category menu.
MEGA should be labelled **MEGA cloud storage**, and its connections to
mega.nz, mega.co.nz or mega.io should be marked as allowed.

### 14. Filter the same list in the terminal.

```bash
./test-outbound-run.sh outbound programs --category "System updates"
```

### 14a. Select a connection in **All programs**. The details below the list should name the program, its category and its store (for a game), describe the program, and say where it connects. If it says **looking up…**, wait a few seconds: the owner and country should appear there.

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
./test-outbound-run.sh outbound control rules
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

The notification should name the pretend game, for example **LG-Test-Game (Standalone, Game)**, give a one-line description, and show
**Connects to:** and the destination. On KDE Plasma, move the pointer over the notification or expand it if
the buttons are not immediately visible. The buttons are **Details**, **Grant**, **Block** and **Keep watching**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game
```

### 28a. Click **Details** on that notification while the watch in the first terminal is still running. A small window should show the same explanation. Close it.

### 28b. Stop the pretend game in the second tab with **Ctrl+C**. To get another notification, run the same pretend game again in the second tab, this time connecting to **8.8.8.8** (Google's public DNS server). Click **Grant** on the notification, check for the confirmation, then stop the game with **Ctrl+C**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game 8.8.8.8
```

### 28c. Open a **third Konsole** tab and check the saved setting. It should be **Granted**. Granted programs normally send no notifications, so the next step changes it back.

```bash
~/linux-guard-outbound-test/test-outbound-run.sh outbound programs --search LG-Test-Game
```

### 28d. Still in the third tab, put the pretend game back to Auto / watch.

```bash
~/linux-guard-outbound-test/test-outbound-run.sh outbound set LG-Test-Game watch
```

### 28e. In the second tab, connect the pretend game to **9.9.9.9** (Quad9's public DNS server). Click **Block** on its notification. The game should disconnect. Stop it with **Ctrl+C**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game 9.9.9.9
```

### 28f. In the third tab, check that the pretend game is **Blocked**, then put it back to Auto / watch.

```bash
~/linux-guard-outbound-test/test-outbound-run.sh outbound programs --search LG-Test-Game
```

```bash
~/linux-guard-outbound-test/test-outbound-run.sh outbound set LG-Test-Game watch
```

### 28g. In the second tab, connect to **1.0.0.1** (another Cloudflare public DNS server). Click **Keep watching** on the notification. The game should stay connected. Stop it with **Ctrl+C**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game 1.0.0.1
```

### 28h. In the third tab, show the saved history. Each program should have the same plain-English explanation as its notification. If a destination is on the known telemetry list, the notification and this report also have a **Known telemetry list** line. You do not need to contact a telemetry service for this test. Close the third tab afterwards if you like.

```bash
~/linux-guard-outbound-test/test-outbound-run.sh outbound report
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

### 32. Confirm that the Linux Guard table is gone. The expected message says **The table inet linux_guard_outbound does not exist. Outbound Control has no firewall rules active.**

```bash
./test-outbound-run.sh outbound control rules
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

### 40. Close and reopen the test window, then press **Turn off Outbound Control**. The password window should explain which action needs the master password and show the reset link because step 39 used a wrong password. Click that link to reset it, or press **Cancel** and use the terminal in the next step.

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

### 44. Confirm that the Linux Guard table is gone. The message should say that **inet linux_guard_outbound** does not exist.

```bash
./test-outbound-run.sh outbound control rules
```

### 44a. Put the pretend game back to Auto / watch, to check the **Block** button while Outbound Control is off.

```bash
./test-outbound-run.sh outbound set LG-Test-Game watch
```

### 44b. Start watching in this terminal again.

```bash
./test-outbound-run.sh outbound watch --interval 2
```

### 44c. In a second Konsole tab, run the pretend game with another address, **8.8.4.4**, and click **Block** on its notification. Linux Guard should explain that **Outbound Control needs turning on first**. It must not ask for a root password or turn blocking on. Stop the program in the second tab and the watch in the first tab with **Ctrl+C**.

```bash
systemd-run --user --scope --collect ~/Games/LG-Test-Game/lg-test-game 8.8.4.4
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

## E. Later: automatic background watch after a normal install

Do these steps only when you have installed version 1.2.0 normally. Do not do them with the test launcher.

### 52a. Shortly after installing or first opening the upgraded version, check the status. **Outbound Watch** should be **ON**, and **Outbound Control** should be **OFF** unless you turned control on yourself.

```bash
linux-guard status
```

### 52b. Open Linux Guard and its **Outbound Watch** tab. The top line should say **Background watch: ON**. Press **Turn background watch off**. Enter your master password if asked.

### 52c. Check that it is off. If you have the 1.2.0 AppImage, running its **install** command again should leave the watch off.

```bash
linux-guard status
```

### 52d. Turn the background watch on again if you want it.

```bash
linux-guard outbound on
```

## Notes for Bazzite

- **Immutable system:** **/etc** is writable on Bazzite, and **/usr/local** points to a writable location.
  The helper does not need **rpm-ostree** layering or a reboot.
- **No nft command:** Bazzite normally lacks the **nft** command. Linux Guard uses **nft** if it exists and
  otherwise the nftables library of **/usr/bin/python3**. View the rules with
  `./test-outbound-run.sh outbound control rules`. Do not put **sudo** before the test launcher.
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
