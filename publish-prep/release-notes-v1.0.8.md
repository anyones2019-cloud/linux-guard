**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.8 HITS THE STREETS!**

*1.0.7 was never released on its own; 1.0.8 carries everything from it plus the news below.*

**THE WINDOW STOPS SHAKING!**
During a full scan the line that shows the file being scanned grew and shrank with every path. That made the
whole content wider than the window, a sideways scroll bar appeared and disappeared, and the content jumped
about - it looked as if the window was shaking. That line is now a label that never asks for the width of its
text: long paths are shortened in the middle ("/home/david/.../file.bin"), the full path is in the tooltip, and
progress text is drawn at most about ten times a second (the newest one always appears). The results table no
longer widens its first column to fit long paths either.

**COLOURS TO MATCH YOUR DESKTOP!**
Linux Guard now follows the desktop's light or dark mode and its accent colour: the Qt colour scheme, the
desktop portal, GNOME/Budgie/Cinnamon settings, GTK's settings.ini (also written by nwg-look), xsettingsd and
KDE's kdeglobals are all read, and where the GTK theme has readable colour definitions its background, text and
selection colours are used. Settings has **Colours** (System / Light / Dark) and **Accent colour** (System, the
nine libadwaita accents, three neon accents, or a #rrggbb code), System being the default. The green, amber, red
and grey status texts are chosen per mode - bright on dark backgrounds, deep on light ones - and pushed until
they reach WCAG AA contrast (4.5:1) against the real background; if the accent is nearly the same hue as a
status colour, that status colour moves to another hue. The "Linux Guard X is out" banner uses the accent too.

**SCHEDULED SCANS, WHERE YOU CAN SEE THEM!**
The main page now has a "Scheduled scans:" line ("Weekly full scan, Mon 12:30" or "No scheduled scan - Set one")
and a **Schedule...** button that jumps to the **Scheduled scans** group, which is now its own page in Settings.
There are two separate schedules, one for the quick scan and one for the full scan, so a daily quick scan and a
weekly full scan can both run. `linux-guard schedule ... --type full` sets the full one.

**THE INSTALLER CAN USE THE PARTS!**
If the single AppImage cannot be downloaded, `install.sh` now fetches the parts LG.part0 to LG.part3 of the same
release, checks each one against `SHA256SUMS`, joins them and checks the joined AppImage before installing.
`LG_PARTS=1` forces the parts. At the end it offers to start Linux Guard.

**SETTINGS, ONE GROUP PER PAGE!**
Settings & help now has a list of groups on the left - Scanning, Scheduled scans, Protection, Updates,
Tray & startup, Appearance, Security, About - and one page on the right for the chosen group. Each page fits
without scrolling at the usual window size. The action buttons above the tabs are in four columns instead of
three, so the tabs below get more room and the whole window no longer scrolls.

**SCHEDULED SCANS, IN PLAIN ENGLISH!**
The Scheduled scans page has two cards side by side, **Quick scan** and **Full scan**, each with an On switch
and one sentence: "Every [day/week/month/year] on [Monday] at [12:30]". Only the fields that make sense are
shown (no day for daily, a day of the month for monthly, a date for yearly). Under each card: the next run,
and a note that a missed scan runs when the computer next starts. Changes are saved with **Save settings**.

**GET YOUR COPY!**

- New install: `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`,
  or download `Linux-Guard-x86_64.AppImage`, then `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade: run the one line or `install` again. Check the download against `SHA256SUMS`.

*The 1.0.7 news (one-line installer, update notice, tray icon, Ubuntu 22.04 build) is in the 1.0.7
edition of the changelog and is included in this build.*
