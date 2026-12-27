**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.1.0 HITS THE STREETS WITH PACKAGE GUARD!**

*Package Guard keeps an eye on the packages you install: AUR build recipes, Flatpak apps and Snap packages.
Everything in 1.0.11 (the steady scan window) and earlier is included.*

**PACKAGE GUARD CHECKS YOUR PACKAGES BEFORE THEY CHECK YOU!**
Some troublemakers hide nasty commands inside AUR build recipes. Package Guard reads the `PKGBUILD` and `.install`
files left in the caches of yay, paru, pikaur, aura and trizen (and `/tmp/makepkg*`), and tells you in plain
English when it spots:
- a download that is run straight away (`curl ... | bash` and friends);
- hidden code, such as base64 or hex text that is decoded and run;
- downloads from Tor `.onion` addresses or bare IP addresses, and programs dropped in `/tmp` or `/dev/shm`;
- npm install hooks and packages known from supply-chain attacks;
- snooping for SSH keys, browser passwords and cookies, or Discord, Slack and Vault tokens;
- reverse shells;
- start-up tricks in `~/.bashrc`, `~/.zshrc`, cron, user systemd services and autostart;
- look-alike names of popular AUR helpers, such as `yay-helper-bin` or `paru-fix`.

**FLATPAK AND SNAP PERMISSIONS, LAID BARE!**
Package Guard also lists your installed Flatpak apps and warns about wide file access (host, host-os, host-etc,
home), access to `~/.ssh` or `~/.gnupg`, permission to talk to Flatpak itself (a way out of the sandbox), all
devices, and the unfiltered session bus. For Snap packages it points out classic (unsandboxed) snaps and risky
connected interfaces such as ssh-keys, personal-files, system-files and password-manager-service.
A warning is a reason to look closely, not proof that a package is bad. Package Guard only reads; it never
builds, installs or changes a package.

**THREE WAYS TO CALL THE GUARD!**
- In the window: press the new **Package Guard** button, then read the results in the **Package Guard** tab.
  **Screen a PKGBUILD...** and **Screen a recipe folder...** check one recipe before you build it.
- In a terminal: `linux-guard packages` checks everything, and `linux-guard scan-pkg PATH` screens one
  `PKGBUILD`, `.install` file or recipe folder.
- **Security check-up** now adds a one-line Package Guard summary.
Long file paths in the new tab are shortened in the middle, so the window keeps its size.

**HARMLESS ATTACK-PATTERN TEST BENCH!**
A new test bench, `tests/test_pkgscan.py`, checks Package Guard against harmless mock copies of these patterns
(plain text that is only read, never run), and checks that a clean recipe raises no false alarm.

**GET YOUR COPY!**
- New install: `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`,
  or download `Linux-Guard-x86_64.AppImage`, then `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade: the update banner ("Update now"), or run the one line or `install` again. Check the download against `SHA256SUMS`.
- If the single AppImage will not download, `LG.part0` to `LG.part3` are the same file in four pieces (`install.sh` joins them for you).
