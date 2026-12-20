//! Entry point for `cargo run -p kairotopos-examples`.
//!
//! All scenario logic lives in `src/lib.rs` so the integration test can assert
//! on the very same run that is printed here.

use std::process::ExitCode;

fn main() -> ExitCode {
    match kairotopos_examples::run() {
        Ok(_report) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("quickstart failed: {error}");
            ExitCode::FAILURE
        }
    }
}
