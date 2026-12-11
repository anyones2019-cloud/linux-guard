# Publish commands for Linux Guard 1.0.8 (NOT RUN - David wants to test the 1.0.8 install first)

Nothing here has been run. The 1.0.8 commit is **local only**; main on GitHub is still 8e44120 (1.0.7).
Token: commands use `gh` (logged in through `GH_TOKEN`) and a one-off credential helper. Never add
`echo $GH_TOKEN`, `set -x` or `GIT_TRACE`.

## 0. Check the release files (/workspace/release-assets-108/, 19 files)
    cd /workspace/release-assets-108 && sha256sum -c SHA256SUMS
    #  AppImage sha256: 0a420111f7c04373e1598946928c08ba630f8df40267b14be9918c5a5224f41f  (81,648,120 bytes)
    #  .zsync sha256:   2bb646dfefa6edd2245d2024810644182fa91a55cf12e103002c47470fd0d25b
    #  parts: LG.part0..LG.part3 (20 MB each, last one smaller), each hashed in SHA256SUMS
    #  + the 12 source tarballs (GPL source offer).
    #  Built with LG_GH_OWNER=anyones2019-cloud, BUNDLE_DB=0, YARA module for Ubuntu 22.04
    #  (newest glibc needed by any bundled file: 2.34).
    #  Do NOT run ./make-release.sh: it rebuilds and the new file would differ from the tested one.

## 1. Local test before anything is published (no release needed)
    cd /workspace/release-assets-108 && python3 -m http.server 8000 --bind 127.0.0.1 &
    LG_BASE=http://127.0.0.1:8000 sh /workspace/linux-guard/install.sh
    LG_BASE=http://127.0.0.1:8000 LG_PARTS=1 sh /workspace/linux-guard/install.sh   # parts path

## 2. Push main (only after David's go)
    cd /workspace/linux-guard
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin main

## 3. Tag and release v1.0.8
    git tag -a v1.0.8 -m "Linux Guard 1.0.8"
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin v1.0.8
    gh release create v1.0.8 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.8" --notes-file publish-prep/release-notes-v1.0.8.md \
      --latest --verify-tag /workspace/release-assets-108/*
    #  install.sh downloads from releases/latest/download/, so the release must be published (not a draft)
    #  and marked latest. A draft or pre-release is NOT seen by releases/latest.

## 4. After the release
    curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh
- AppImageHub and AUR: packaging/aur/linux-guard-bin (PKGBUILD/.SRCINFO on 1.0.8, AppImage checksum above).
