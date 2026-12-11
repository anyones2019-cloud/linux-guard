# Publish commands for Linux Guard 1.0.7 (NOT RUN - needs David's go-ahead for the tag and release)

Same pattern as PUBLISH-COMMANDS-1.0.6.md. Nothing here has been run.
main (8e44120, 1.0.7) was pushed to GitHub on 10 Dec 2026 (David: "load to git ok"). On GitHub there
is still only the tag and release **v1.0.4**; v1.0.5 and v1.0.6 were never tagged or released, so
1.0.7 becomes the latest release after v1.0.4 and its notes carry the news of all three editions.

Token: the commands use `gh` (logged in through `GH_TOKEN`) and a one-off credential helper for git.
None of them prints the token. Never add `echo $GH_TOKEN`, `set -x` or `GIT_TRACE`.

## 0. Check the release files (prepared in /workspace/release-assets-107/)
    cd /workspace/release-assets-107 && sha256sum -c SHA256SUMS
    #  AppImage sha256: 7d07903e7f0f37ee33f4164def27385ca60e64b875d1a0647b9a8497e50c8e79  (81,611,256 bytes)
    #  .zsync sha256:   cbbd20d90a33803bdefed33be82f55c89749b346d2101e7ea9e2fb93ce9d035b
    #  15 files (14 hashed in SHA256SUMS + SHA256SUMS itself): the lean AppImage (no signatures bundled),
    #  its .zsync, the 12 source tarballs (GPL source offer), SHA256SUMS - same list as v1.0.4.
    #  The AppImage was built with LG_GH_OWNER=anyones2019-cloud, BUNDLE_DB=0, and the YARA module
    #  compiled on Ubuntu 22.04 (no bundled file needs glibc newer than 2.34).
    #  Parts for hand copying: out-appimage/1.0.7/parts/ (LG.part0..3, join:
    #  cat LG.part0 LG.part1 LG.part2 LG.part3 > Linux-Guard-x86_64.AppImage). Not uploaded.
    #  Do NOT run ./make-release.sh: it rebuilds the AppImage and the new file would differ from the
    #  tested one and from the AUR checksum.
    #  install.sh needs these exact asset names (Linux-Guard-x86_64.AppImage and SHA256SUMS) on the
    #  release; after publishing, test:  curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh

## 1. Check main is on GitHub
    cd /workspace/linux-guard
    git fetch origin && git log --oneline -1 origin/main      # expect 8e44120
    git status --short                                       # publish-prep/ untracked is fine

## 2. Tag v1.0.7 on 8e44120 (starts the "Distro test" workflow; create the release straight after,
##    because the workflow downloads the AppImage from the release and retries for ~6 minutes)
    git tag -a v1.0.7 8e44120 -m "Linux Guard 1.0.7"
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin v1.0.7

## 3. Create the release with the notes and the 15 files
    gh release create v1.0.7 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.7" --notes-file publish-prep/release-notes-v1.0.7.md \
      --latest --verify-tag /workspace/release-assets-107/*
    #  exactly one .AppImage - never a full build with bundled signatures.

## 4. Check the release and watch the distro test
    gh release view v1.0.7 --repo anyones2019-cloud/linux-guard --json assets -q '.assets[].name'
    gh run list --repo anyones2019-cloud/linux-guard --workflow distro-test.yml --limit 3
    gh run watch --repo anyones2019-cloud/linux-guard
    gh workflow run distro-test.yml --repo anyones2019-cloud/linux-guard -f tag=v1.0.7   # re-run by hand

## 5. After the release
- Test the real update notice: install 1.0.6/1.0.4 and run `linux-guard self-update --check`
  (before v1.0.7 exists the check finds v1.0.4 and says "up to date" for any newer local build).
- AppImageHub (see appimagehub-1.0.7.md) and AUR (see packaging/aur/linux-guard-bin/README-AUR.md;
  PKGBUILD and .SRCINFO are already on 1.0.7 with the AppImage checksum above).
