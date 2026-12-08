use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("site/ is inside the repo")
        .to_path_buf();
    let mut out = root.join("target").join("site");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--out", Some(dir)) => out = PathBuf::from(dir),
            _ => {
                eprintln!("usage: klavo-site [--out <dir>]");
                return ExitCode::from(2);
            }
        }
    }
    match klavo_site::build(&klavo_site::Config {
        root,
        out: out.clone(),
    }) {
        Ok(report) => {
            println!("built {} pages into {}", report.pages.len(), out.display());
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for e in &errors {
                eprintln!("{e}");
            }
            eprintln!("{} error(s); nothing usable was built", errors.len());
            ExitCode::FAILURE
        }
    }
}
