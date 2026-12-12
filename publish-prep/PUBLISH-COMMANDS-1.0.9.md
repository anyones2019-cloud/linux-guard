# Publish commands for Linux Guard 1.0.9 (NOT RUN - waiting for David's final go)

Nothing here has been run. GitHub `main` is still at 8e44120 (1.0.7); the local commits 1.0.8 (7480686)
and 1.0.9 (see `git log`) are not pushed, so pushing main publishes both. No tag, release, AppImageHub /retest or AUR push yet.
Token: commands use `gh` (logged in through `GH_TOKEN`) and a one-off credential helper. Never add
`echo $GH_TOKEN`, `set -x` or `GIT_TRACE`.

## 0. Check the release files (/workspace/release-assets-109/, 19 files)
    cd /workspace/release-assets-109 && sha256sum -c SHA256SUMS
    #  AppImage sha256: dbb86a5e52d339a00e96f89accbf20c5e68221a66461d34730eb113d1580d34e  (81,656,312 bytes)
    #  .zsync sha256:   2af17320e12d723dc5f0d34af25d210787ab8f78a89d6a796878cdc967a5efb3
    #  parts LG.part0..3 (20 MB each, the last smaller), each hashed in SHA256SUMS, + 12 source tarballs.
    #  Built with LG_GH_OWNER=anyones2019-cloud, BUNDLE_DB=0, YARA module for Ubuntu 22.04 (newest glibc needed: 2.34).
    #  Do NOT run ./make-release.sh: it rebuilds and the new file would differ from the tested one.

## 1. Local install test (no release needed; install.sh works with local parts and with GitHub releases)
    cd /workspace/release-assets-109 && python3 -m http.server 8000 --bind 127.0.0.1 &
    LG_BASE=http://127.0.0.1:8000 sh /workspace/linux-guard/install.sh
    LG_BASE=http://127.0.0.1:8000 LG_PARTS=1 sh /workspace/linux-guard/install.sh

## 2. Push main
    cd /workspace/linux-guard
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin main

## 3. Tag and release v1.0.9 (create the release straight after the tag: the distro-test workflow downloads from it)
    git tag -a v1.0.9 -m "Linux Guard 1.0.9"
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin v1.0.9
    gh release create v1.0.9 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.9" --notes-file publish-prep/release-notes-v1.0.9.md \
      --latest --verify-tag /workspace/release-assets-109/*
    #  exactly one .AppImage; a draft or pre-release is NOT seen by releases/latest.

## 4. After the release
    gh release view v1.0.9 --repo anyones2019-cloud/linux-guard --json assets -q '.assets[].name'
    curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh
- Real update-notice check: 1.0.8 on David's Fedora should show "Linux Guard 1.0.9 is out".
- AppImageHub /retest and AUR (packaging/aur/linux-guard-bin; PKGBUILD/.SRCINFO already on 1.0.9 with the checksum above).
