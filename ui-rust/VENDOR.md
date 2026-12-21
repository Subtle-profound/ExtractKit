# ui-rust vendored dependencies (offline-pinned)

- Registry: crates.io, resolved via rsproxy sparse mirror during setup.
- Vendored on 2026-12-22: 61 crates under `vendor/`, covering default serde/serde_json and the optional `gui` feature (egui 0.31.1 / egui_glow 0.31.1 / glow 0.16.0).
- Source config: `.cargo/config.toml` replaces crates-io with `vendor/`, points the aarch64 linker and archiver at absolute NDK r30 paths. All builds run with `--offline`; no network needed.
- Checksums: every crate has `.cargo-checksum.json` with full per-file SHA-256 plus the package checksum from Cargo.lock.
- Cargo.lock pins exact versions. Default feature set excludes GUI deps; enable with `--features gui` when the Rust renderer work starts.
- Re-verify: `cargo check --offline --features gui` and `cargo build --offline --release --target aarch64-linux-android` from `ui-rust/`.
