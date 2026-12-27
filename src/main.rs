//! Acheron v0.1.0 — CLI/API-only server panel.
//! Module ownership per SPEC.md: this file only declares modules and
//! hands argv to `api::run`.

mod api;
mod dns;
mod helpers;
mod http;
mod json;
mod model;
mod services;
mod singbox;
mod state;
mod sub;
mod util;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(api::run(args));
}
