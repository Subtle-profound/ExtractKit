// SPDX-License-Identifier: MPL-2.0
//! Standalone manager-blob kernel-module extractor used by the unified
//! finalizer's kopatch path.  It is chain-neutral: no chain engine, profile,
//! address or KASLR data is read.  Usage: ek-extractko <blob> <out_dir> [release]
mod extractko;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: ek-extractko <blob> <out_dir> [release]");
        std::process::exit(2);
    }
    extractko::run(&args);
}
