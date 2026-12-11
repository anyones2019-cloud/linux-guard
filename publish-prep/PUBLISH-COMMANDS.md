# Publish commands for Linux Guard 1.0.4 (NOT RUN - needs David's go-ahead)

Run from /workspace/linux-guard. `gh` on this box is not logged in to GitHub yet.

## 0. Check the assets first
    cd /workspace/linux-guard/release-assets && sha256sum -c SHA256SUMS

## 1. Create the public repo (empty: no README, licence or .gitignore)
    cd /workspace/linux-guard
    gh repo create anyones2019-cloud/linux-guard --public \
      --description "Desktop virus scanner, Downloads watch and firewall helper for Linux, built on ClamAV (AppImage)"

## 2. Push the local history
    git remote add origin https://github.com/anyones2019-cloud/linux-guard.git
    git push -u origin main

## 3. Tag v1.0.4 (annotated) and push the tag
    git tag -a v1.0.4 -m "Linux Guard 1.0.4"
    git push origin v1.0.4

## 4. Create release v1.0.4 with the 14 assets in release-assets/
    cd /workspace/linux-guard
    gh release create v1.0.4 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.4" --notes-file publish-prep/release-notes-v1.0.4.md \
      --latest --verify-tag \
      release-assets/Linux-Guard-x86_64.AppImage \
      release-assets/Linux-Guard-x86_64.AppImage.zsync \
      release-assets/SHA256SUMS \
      release-assets/appimage-type2-runtime-fedfad5.tar.gz \
      release-assets/clamav-1.5.5.tar.gz \
      release-assets/libfuse-3.15.0.tar.xz \
      release-assets/openssl-3.5.10.tar.gz \
      release-assets/pyside-setup-everywhere-src-6.12.1.tar.xz \
      release-assets/qtbase-everywhere-src-6.12.1.tar.xz \
      release-assets/qtsvg-everywhere-src-6.12.1.tar.xz \
      release-assets/qtwayland-everywhere-src-6.12.1.tar.xz \
      release-assets/squashfuse-0.5.2.tar.gz \
      release-assets/yara-4.5.4.tar.gz \
      release-assets/yara-python-4.5.4-sdist.tar.gz \
      release-assets/yara-python-4.5.4.tar.gz

## 5. Optional settings (browser): topics, private vulnerability reporting (Settings > Security).

## 6. AppImageHub (after the release exists)
    gh repo fork AppImage/appimage.github.io --clone
    cd appimage.github.io
    printf 'https://github.com/anyones2019-cloud/linux-guard/\n' > data/Linux_Guard
    git add data/Linux_Guard
    git commit -m "Add Linux Guard"
    git push
    gh pr create --repo AppImage/appimage.github.io --title "Add Linux Guard" \
      --body "Adds Linux Guard, a desktop virus scanner built on ClamAV: https://github.com/anyones2019-cloud/linux-guard/"
