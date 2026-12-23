//! The `freedom-cored` program. Everything it does is the library's
//! (`src/lib.rs`), which an app links to run the engine in its own process
//! (design 0018).

use std::process::ExitCode;

fn main() -> ExitCode {
    freedom_cored::main()
}
