use std::process::exit;
use wg_road_cli::Role;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = wg_road_cli::run(Role::Server, &args) {
        eprintln!("wg-road-srv: {e}");
        exit(2);
    }
}
