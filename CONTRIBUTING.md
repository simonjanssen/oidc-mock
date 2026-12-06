# Contributing

## Dependency footprint

Keep `cargo tree` small for users of this crate:

- Check for duplicates before and after changing dependencies: `cargo tree -d -e normal`.
- Find who pulls a duplicate in: `cargo tree -e normal -i <crate>@<version>`.
- Match the versions `openidconnect` uses for shared crates (e.g. `rsa`, `rand`) and bump them when it does, rather than adding a second copy.
- Disable default features and enable only what is needed.
