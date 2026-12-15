**EXTRA! EXTRA! READ ALL ABOUT IT! LINUX GUARD 1.0.10 HITS THE STREETS!**

*A short edition: one fix, asked for by a reader on a Dell with Fedora 45 GNOME. Everything in 1.0.9 (the GNOME top-bar tray icon) and 1.0.8 is included.*

**"UPDATE NOW" NO LONGER SLAMMED BY A 403!**
Some readers pressed **Update now** and were told "Could not reach GitHub (HTTP 403)". The culprit was GitHub's
rate limit: a computer with no GitHub account may only ask GitHub's release list (the API) 60 times an hour,
and a busy connection can use that up. Now Linux Guard does not give up at the first refusal:
- If the API says 403 or 429, it asks the public releases page (`github.com/.../releases/latest`) instead, which
  is not counted against that limit, and reads the newest version from where that page points.
- If that fails too, it uses the release the update banner already found earlier, because the downloads do not use the API.
- If GitHub really is limiting requests, the message now says so in plain words ("GitHub is limiting requests from
  this internet connection for now ... wait about an hour and try again, or install the new version by hand")
  instead of a bare "HTTP 403".
- Downloads are tried up to three times, with a short wait, when GitHub answers 403, 429, 500, 502, 503 or 504
  or the connection drops.

**GET YOUR COPY!**
- New install: `curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh`,
  or download `Linux-Guard-x86_64.AppImage`, then `chmod +x Linux-Guard-x86_64.AppImage && ./Linux-Guard-x86_64.AppImage install`.
- Upgrade: the update banner ("Update now"), or run the one line or `install` again. Check the download against `SHA256SUMS`.
- If the single AppImage will not download, `LG.part0` to `LG.part3` are the same file in four pieces (`install.sh` joins them for you).
