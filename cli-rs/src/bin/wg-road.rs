use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = cli_rs::run_interface(&args) {
        eprintln!("wg-road: {e}");
        exit(2);
    }
}
