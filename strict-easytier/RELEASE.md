# Foundation strict runtime releases

The `foundation` branch builds the strict runtime for Windows x64 and Android arm64. Pull requests targeting that branch and pushes to it produce two GitHub Actions artifacts. A manual run also produces build artifacts.

To publish a prerelease, tag the reviewed commit with `easytier-strict-v1-rN`, where `N` is the next release number, and push the tag. The tag run builds both platforms. The release job uses that run's outputs, checks the Android checksum manifest and the three ZIP archives, uploads the five files to a draft, and checks their SHA-256 digests on GitHub before publishing.

| Platform | Release assets |
| --- | --- |
| Windows x64 | `strict-easytier-windows-x64.zip`, `strict-easytier-windows-source.zip` |
| Android arm64 | `libeasytier_ffi.so`, `strict-easytier-android-source.zip`, `SHA256SUMS` |

If publishing is interrupted, rerun the failed job on the original tag run. It can finish the draft using the original build artifacts. After publication, a rerun checks the published digests and leaves the release intact. Use a new release number for different binaries. Sunshine pins the Windows ZIP, core and Wintun digests. VPlus pins the Android library and corresponding source archive.
