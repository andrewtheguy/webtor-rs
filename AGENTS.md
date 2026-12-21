Strict no backward compatibility or legacy code path under any circumstances, bump package version to signal breaking changes instead.

No change logs on the repo because git already tracks all changes, and the commit history is the change log.

run cargo clippy and cargo test after rust changes; a `cargo fmt` reformat alone runs neither

the crates are `#![forbid(unsafe_code)]`; a type that has to be `Send` for Arti but holds browser objects goes in `send_wrapper::SendWrapper`, never an `unsafe impl`. After a dependency upgrade, or a change to code that parses, frames or encrypts bytes, run `scripts/miri.sh` (the native tests under Miri, proptests skipped; CI runs it too)

rust is kept as `cargo fmt` formats it under `rustfmt.toml`, `reference/onion-cli-poc` outside the workspace through `--manifest-path`, and CI checks it

use biome for lint for javascript projects, and use async await instead of promises unless promises is meant for a specific reason

when a branch changes anything under crates/, bump the webtor-wasm patch version once on that branch, and leave the other crates' versions alone
