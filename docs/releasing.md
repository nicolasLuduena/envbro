# Releasing

1. Set `version` in `Cargo.toml` to one that was never released, neither here nor on [crates.io](https://crates.io/crates/envbro/versions). Build once so that `Cargo.lock` follows, and commit both.
2. Tag that commit `v<version>` and push the tag.

[`release.yml`](../.github/workflows/release.yml) then builds every binary, tries `install.sh` on each platform with them, and creates the GitHub release. It stops before publishing if the tag doesn't match the version in `Cargo.toml`. A version with a hyphen, such as `v1.0.0-rc.1`, becomes a prerelease, which "latest" skips.

The last job publishes the same commit to crates.io. It waits until a maintainer approves it under "Review deployments" on the workflow run. A version on crates.io can't be deleted or replaced, only yanked.

No crates.io token is stored anywhere. crates.io [trusts](https://crates.io/docs/trusted-publishing) the workflow `release.yml` of this repository in the GitHub environment `crates-io`, and gives each run a token that expires after 30 minutes. The environment only accepts `v*` tags. If you rename the workflow or the environment, change it in the crate's settings on crates.io too.

One version number must always mean the same code, because an updater compares nothing else. So `v0.1.0` can't be tagged: crates.io already has a 0.1.0, built from older code.

## Release files

`install.sh` and `envbro update` rely on these names. Installed copies of envbro and old copies of the script keep asking for them, so don't rename them.

| Platform | File |
| --- | --- |
| Linux x86_64 | `envbro-x86_64-unknown-linux-musl` |
| Linux arm64 | `envbro-aarch64-unknown-linux-musl` |
| macOS x86_64 | `envbro-x86_64-apple-darwin` |
| macOS arm64 | `envbro-aarch64-apple-darwin` |
| All | `SHA256SUMS` |

- Each binary is the bare executable, not an archive. It has to be made executable after downloading.
- The Linux binaries are static, so a glibc system uses the `musl` file too. The name to ask for depends on the OS and architecture, not on the target envbro was compiled for: `cargo install` on Linux usually builds for `gnu`, which has no release file.
- `SHA256SUMS` is `sha256sum` output, one `<64 lowercase hex digits>  <file>` line per binary, with two spaces. Match the whole file name, and treat a missing line as a failed check.

## URLs

No GitHub API call is needed. Both forms answer with redirects.

- Latest: `https://github.com/nicolasLuduena/envbro/releases/latest/download/<file>`
- One version: `https://github.com/nicolasLuduena/envbro/releases/download/v<version>/<file>`

To try unpublished files, serve them under the same paths and set `ENVBRO_RELEASES_URL`, which replaces `https://github.com/nicolasLuduena/envbro/releases` for both `install.sh` and `envbro update`. For `envbro update`, `<url>/latest` also has to redirect to a URL that ends in `/releases/tag/v<version>`, as described below.

`https://github.com/nicolasLuduena/envbro/releases/latest` redirects to `.../releases/tag/v<version>`, which gives the latest version number. While there is no release at all, it redirects to `.../releases` instead, so only read a version from a URL that contains `/releases/tag/v`.
