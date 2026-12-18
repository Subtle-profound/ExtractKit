# Third-party notices

## Repository code — MPL-2.0

`src/`, `Cargo.toml` and `README.md` are Copyright (c) 2026 Aoki-Shinshi,
licensed under MPL-2.0 (`LICENSE`, `NOTICE`, `LICENSES/MPL-2.0.txt`).

## Adapted code — MPL-2.0

The in-process 99163 synthetic-event string read in `src/main.rs` is adapted
from the author's `cc99233-m8-shell-root` (`src/kread99163.rs`), also published
under MPL-2.0.

## External components (not bundled)

- The KernelSU manager LKO (`hb-manager-patched.ko`) is supplied by the
  caller; it is not distributed in this repository.
- The 98499 Wacom OOB read and the 99490+99163 live-object slide sources are
  external research used as KASLR oracles; no code from them is bundled.

No third-party crates are used (`Cargo.lock` contains only this package), and
no Linux kernel source excerpts are quoted in this repository.
