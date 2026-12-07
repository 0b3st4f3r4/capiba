#![forbid(unsafe_code)]

//! Thin binary entrypoint for `capiba-etl`.
//!
//! All subcommand routing, argument parsing, custody verification, and connector
//! dispatch live in `crate::cli`.

mod cli;

#[tokio::main]
async fn main() {
    let exit_code = cli::run().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
