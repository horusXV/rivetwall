# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

This policy covers official Windows binaries published on [GitHub Releases](https://github.com/horusXV/rivetwall/releases) for **Rivetwall**.

## What is signed

- Official Windows release executables (`Rivetwall.exe`, `rivet-cli.exe`, `Rivetwall-<version>-win64.exe`)
- Official Windows Inno Setup installer (`Rivetwall-<version>-setup.exe`)
- Portable archive contents (`Rivetwall-<version>-win64-portable.zip`)

Local developer builds and third-party components are not signed by this policy.

## Provenance and build process

All signed binaries are built automatically from tagged commits in the public repository [`horusXV/rivetwall`](https://github.com/horusXV/rivetwall) using the GitHub Actions workflow [`.github/workflows/release.yml`](.github/workflows/release.yml). Build artifacts are submitted directly from GitHub Actions to SignPath for verification and signing.

## Team roles

- **Committers, reviewers, and approvers:** [@horusXV](https://github.com/horusXV)

All repository and signing accounts are protected with multi-factor authentication (MFA).

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it (for example: optional IPCheck geolocation lookups, user-configured URL blocklist subscriptions, or manual/opt-in update checks against GitHub Releases).
