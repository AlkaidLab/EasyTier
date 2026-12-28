# Foundation strict runtime releases

The `foundation` branch builds the strict runtime for Windows x64, Android arm64 and macOS arm64/x86_64. Pull requests targeting that branch and pushes to it produce GitHub Actions artifacts for every platform. A manual run also produces build artifacts.

The Windows strict build defaults to `--rpc-mode disabled` and opens no management port. Ordinary builds default to `full`. For connector status only, pass `--rpc-mode connector --rpc-portal 127.0.0.1:<port> --rpc-portal-whitelist 127.0.0.1/32`. This allows local processes to call `ListConnector`. The `readonly` mode also exposes peer and route queries. Changing modes requires a restart.

To publish a prerelease, tag the reviewed commit with `easytier-strict-v1-rN`, where `N` is the next release number, and push the tag. The tag run builds every platform. The release job uses that run's outputs, checks the Android and macOS checksum manifests and the six ZIP archives, uploads the ten files to a draft, and checks their SHA-256 digests on GitHub before publishing.

| Platform | Release assets |
| --- | --- |
| Windows x64 | `strict-easytier-windows-x64.zip`, `strict-easytier-windows-source.zip` |
| Android arm64 | `libeasytier_ffi.so`, `strict-easytier-android-source.zip`, `SHA256SUMS` |
| macOS arm64 | `strict-easytier-macos-arm64.zip`, `strict-easytier-macos-source.zip`, `SHA256SUMS-macos-arm64` |
| macOS x86_64 | `strict-easytier-macos-x86_64.zip`, `SHA256SUMS-macos-x86_64` |

If publishing is interrupted, rerun the failed job on the original tag run. It can finish the draft using the original build artifacts. After publication, a rerun checks the published digests and leaves the release intact. Use a new release number for different binaries. Sunshine pins the Windows ZIP, core and Wintun digests. VPlus pins the Android library and corresponding source archive. Moonlight Qt pins the Windows and macOS runtime ZIP digests.
