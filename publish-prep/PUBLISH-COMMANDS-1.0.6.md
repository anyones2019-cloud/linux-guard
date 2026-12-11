# Publish commands for Linux Guard 1.0.6 (NOT RUN - needs David's go-ahead)

Same pattern as PUBLISH-COMMANDS-1.0.5.md. Nothing here has been run.
main (6f1721c, 1.0.6) is already on GitHub. On GitHub there is only the tag and release **v1.0.4**
(v1.0.5 was never tagged or released), so 1.0.6 becomes the latest release after v1.0.4.

Token: the commands use `gh`, which is logged in through `GH_TOKEN` in the environment, and the
git push uses a one-off credential helper. None of them prints the token. Never add
`echo $GH_TOKEN`, `set -x` or `GIT_TRACE` to these steps.

## 0. Check the release files (prepared in /workspace/release-assets-106/)
    cd /workspace/release-assets-106 && sha256sum -c SHA256SUMS
    #  expect for the AppImage: 346e1ce6462bffc0f1f7e93c91dda1d4291bfe8e007b2d97e96d5f5d223460b3
    #  15 files (14 hashed in SHA256SUMS + SHA256SUMS itself): the lean AppImage (no signatures bundled), its .zsync, the 12 source tarballs
    #  (GPL source offer), SHA256SUMS - the same list as the v1.0.4 release.
    #  The .sha256 file and parts/ in out-appimage/1.0.6 are only for copying by hand; not uploaded.
    #  This AppImage was REBUILT on 10 Dec 2026 (20:12 UK time) with the YARA module compiled in an
    #  Ubuntu 22.04 root filesystem (glibc 2.35) - no file needs glibc newer than 2.34. It replaces the
    #  first 1.0.6 build (sha256 aa7f3648..., which needed glibc 2.38 and failed on Ubuntu 22.04).
    #  Size 81,574,392 bytes. zsync sha256 b0e18443...805c. Parts for hand copying: out-appimage/1.0.6/parts/
    #  (LG.part0..3; join: cat LG.part0 LG.part1 LG.part2 LG.part3 > Linux-Guard-x86_64.AppImage).
    #  Do NOT run ./make-release.sh: it rebuilds the AppImage (build-appimage.sh downloads the
    #  newest runtime), and the new file could differ from the tested one and from the AUR checksum.

## 1. Check main is on GitHub
    cd /workspace/linux-guard
    git fetch origin && git log --oneline -1 origin/main      # expect 6f1721c
    git status --short                                       # publish-prep/ untracked is fine

## 2. Tag v1.0.6 on 6f1721c (starts the "Distro test" workflow; create the release straight after,
##    because the workflow downloads the AppImage from the release and retries for ~6 minutes)
    git tag -a v1.0.6 6f1721c -m "Linux Guard 1.0.6"
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin v1.0.6

## 3. Create the release with the notes and the 15 files
    gh release create v1.0.6 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.6" --notes-file publish-prep/release-notes-v1.0.6.md \
      --latest --verify-tag /workspace/release-assets-106/*
    #  exactly one .AppImage - never a full build with bundled signatures.

## 4. Check the release and watch the distro test
    gh release view v1.0.6 --repo anyones2019-cloud/linux-guard --json assets -q '.assets[].name'
    gh run list --repo anyones2019-cloud/linux-guard --workflow distro-test.yml --limit 3
    gh run watch --repo anyones2019-cloud/linux-guard
    #  re-run by hand if needed:
    gh workflow run distro-test.yml --repo anyones2019-cloud/linux-guard -f tag=v1.0.6
    #  If the tag push happened long before the release, the first run may fail to download the
    #  AppImage; run it again by hand.

## 5. After the release: AppImageHub (see appimagehub-1.0.6.md) and AUR
##    (see packaging/aur/linux-guard-bin/README-AUR.md)
