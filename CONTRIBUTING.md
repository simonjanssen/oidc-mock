# Contributing

## Dependency footprint

Keep `cargo tree` small for users of this crate:

- Check for duplicates before and after changing dependencies: `cargo tree -d -e normal`.
- Find who pulls a duplicate in: `cargo tree -e normal -i <crate>@<version>`.
- Match the versions `openidconnect` uses for shared crates (e.g. `rsa`, `rand`) and bump them when it does, rather than adding a second copy.
- Disable default features and enable only what is needed.

## Breaking changes

The `semver` CI check (`cargo-semver-checks`) is expected to fail on PRs that break the public API, since `Cargo.toml` still holds the old version. It is not a required check. Mark such PRs with a `!` conventional commit title (e.g. `feat!: ...`) so release-please bumps the version accordingly (minor while pre-1.0).

On feature PRs the failure is informational. Release PRs must pass: a failure there means the version bump is too small (e.g. a missing `!`).
