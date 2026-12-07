# Credits

Linux Guard is written and maintained by David Watters.

It builds on other people's work:

- **ClamAV**, by Cisco Talos and the ClamAV community. Linux Guard runs the official
  `clamscan` and `freshclam` programs and downloads the official signature databases with
  `freshclam`. https://www.clamav.net/
- **Linux Malware Detect (LMD)**, by R-fx Networks (Ryan MacDonald). Linux Guard downloads the
  LMD signature pack from rfxn.com when you update and loads it into ClamAV.
  https://www.rfxn.com/projects/linux-malware-detect/
- **YARA**, by VirusTotal and the YARA authors, used through **yara-python**.
  https://virustotal.github.io/yara/
- **YARA Forge**, which packages community YARA rules. The rules are downloaded when you
  update, not shipped. https://github.com/YARAHQ/yara-forge
- **Qt** and **PySide6**, by The Qt Company and contributors, for the window.
- **Python**, and the python-build-standalone project, which builds the Python used inside the
  AppImage. https://github.com/astral-sh/python-build-standalone
- **AppImage** and **appimagetool**, by the AppImage project, for the packaging.
  **zsync**, by Colin Phipps, for delta updates.

Linux Guard is an independent project. It is not made, reviewed or endorsed by Cisco, Cisco
Talos, R-fx Networks, VirusTotal or the other projects above. ClamAV is a trademark of Cisco.
The names are used only to say which software is being run.

Licence texts are in the `licenses/` folder. See also `THIRD-PARTY-NOTICES.md`.
