# Publish commands for Linux Guard 1.0.10

Same recipe as 1.0.9 (see PUBLISH-COMMANDS-1.0.9.md). Files are in /workspace/release-assets-1010/ (19 files: AppImage,
.zsync, LG.part0..3, 12 source tarballs, SHA256SUMS). Do NOT run ./make-release.sh again (it would rebuild a different file).
Built with LG_GH_OWNER=anyones2019-cloud BUNDLE_DB=0 ./build-appimage.sh; parts: split -b 20971520 -d -a 1 (LG.part0..3).
AppImage sha256: 8efa786cd839bb2e580ef0fd902f1f196d99ce8fbf5ea2a456b53c54f3e63d2e (81,660,408 bytes).
Token: never echo GH_TOKEN, no set -x, no GIT_TRACE.

    cd /workspace/release-assets-1010 && sha256sum -c SHA256SUMS
    cd /workspace/linux-guard
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin main
    git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' push origin v1.0.10
    gh release create v1.0.10 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.10" --notes-file publish-prep/release-notes-v1.0.10.md \
      --latest --verify-tag /workspace/release-assets-1010/*
    gh release view v1.0.10 --repo anyones2019-cloud/linux-guard --json assets -q '.assets[].name'

Not part of this: AppImageHub /retest and AUR push (packaging/aur/linux-guard-bin is already on 1.0.10 with the new checksum) - only on David's say-so.
