use cli_rs::Role;
use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = cli_rs::run(Role::Server, &args) {
        eprintln!("wg-server-rust: {e}");
        exit(2);
    }
}
