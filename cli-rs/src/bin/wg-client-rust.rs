use std::process::exit;
use cli_rs::Role;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = cli_rs::run(Role::Client, &args) {
        eprintln!("wg-client-rust: {e}");
        exit(2);
    }
}
