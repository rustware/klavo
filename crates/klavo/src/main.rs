use clap::Parser;

/// Team secrets in your repo, unlocked by your password manager.
#[derive(Parser)]
#[command(name = "klavo", version, about)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}
