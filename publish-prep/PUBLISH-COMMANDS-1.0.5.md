# Publish commands for Linux Guard 1.0.5 (NOT RUN - needs David's go-ahead)

Run from /workspace/linux-guard. The repository and v1.0.4 already exist on GitHub.

## 1. Build the release files with the real account name, run the tests, check the sums
    tests/run-tests.sh
    ./make-release.sh anyones2019-cloud
    cd release-assets && sha256sum -c SHA256SUMS && cd ..
    ./release-assets/Linux-Guard-x86_64.AppImage --appimage-updateinformation
    #  expect: gh-releases-zsync|anyones2019-cloud|linux-guard|latest|Linux-Guard-*x86_64.AppImage.zsync

## 2. Push main (the 1.0.5 commit)
    git push origin main

## 3. Tag and release (the tag starts the "Distro test" workflow; create the release straight after)
    git tag -a v1.0.5 -m "Linux Guard 1.0.5"
    git push origin v1.0.5
    gh release create v1.0.5 --repo anyones2019-cloud/linux-guard \
      --title "Linux Guard 1.0.5" --notes-file publish-prep/release-notes-v1.0.5.md \
      --latest --verify-tag release-assets/*
    #  release-assets/ must hold exactly one .AppImage (the lean one) - never the full build.

## 4. Watch the distro test
    gh run list --repo anyones2019-cloud/linux-guard --workflow distro-test.yml --limit 3
    gh run watch --repo anyones2019-cloud/linux-guard
    #  re-run by hand if needed:
    gh workflow run distro-test.yml --repo anyones2019-cloud/linux-guard -f tag=v1.0.5

## 5. Repository settings (browser, once): Settings > Security > "Private vulnerability reporting"
   must be on, because the new issue forms point security reports there.
