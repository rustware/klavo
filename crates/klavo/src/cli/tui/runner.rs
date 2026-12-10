//! Runs what the view asked for as real `klavo` commands, in the normal terminal.

use std::path::Path;

use super::app::Request;
use crate::cli::{dispatch, parse_command, render, set_value};
use crate::ops::Ctx;
use crate::term::clean_line;

/// The command line the arguments stand for, as it would be typed.
pub fn invocation_line(args: &[String]) -> String {
    let line = format!("klavo {}", shell_words::join(args));
    clean_line(&line).into_owned()
}

/// Runs `request` and returns the exit code of each command run; `cwd` is the
/// folder that holds `.sops.yaml`. `pause` is called once the output is
/// complete, so it can be read before the view comes back.
pub fn perform(ctx: &mut Ctx, request: Request, cwd: &Path, pause: &mut dyn FnMut()) -> Vec<i32> {
    match request {
        Request::Quit | Request::Reload => Vec::new(),
        Request::Commands(lists) => {
            let mut codes = Vec::new();
            let total = lists.len();
            for list in &lists {
                println!("$ {}", invocation_line(list));
                let code = run_one(ctx, list, cwd);
                codes.push(code);
                if code != 0 {
                    if codes.len() < total {
                        println!("Stopped: the commands after this one weren't run.");
                    }
                    break;
                }
            }
            println!();
            pause();
            codes
        }
        Request::Set { path, name, value } => {
            let args = ["set".to_string(), "--".into(), path.clone(), name.clone()];
            println!("$ {}", invocation_line(&args));
            let code = match set_value(ctx, cwd, &path, &name, value) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("{}", render::error(&e));
                    1
                }
            };
            println!();
            pause();
            vec![code]
        }
    }
}

fn run_one(ctx: &mut Ctx, list: &[String], cwd: &Path) -> i32 {
    let command = match parse_command(list) {
        Ok(command) => command,
        Err(e) => {
            let _ = e.print();
            return 2;
        }
    };
    match dispatch(ctx, command, true, cwd) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{}", render::error(&e));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn every_request_the_view_makes_parses() {
        for list in [
            &["onboard"][..],
            &["onboard", "-g", "staging", "-g", "prod"],
            &["whoami"],
            &["sync"],
            &["init"],
            &["add", "-g", "staging", "--", "bob ssh-ed25519 AAAA age1x"],
            &["add", "--", "bob ssh-ed25519 AAAA age1x"],
            &["grant", "--", "bob", "staging"],
            &["revoke", "--", "bob", "staging"],
            &["grant", "--", "bob", "staging", "prod"],
            &["revoke", "--", "bob", "staging", "prod"],
            &["remove", "--", "bob"],
            &["edit", "--", "secrets/a.yaml"],
            &["group", "add", "--", "ops", "ops/**", "infra/**"],
        ] {
            assert!(parse_command(&args(list)).is_ok(), "{list:?}");
        }
        assert!(parse_command(&args(&["grant", "--", "bob"])).is_err());
        assert!(parse_command(&[]).is_err());
        assert!(parse_command(&args(&["no-such-command"])).is_err());
    }
}
