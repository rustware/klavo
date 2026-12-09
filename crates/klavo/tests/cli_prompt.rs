use klavo::cli::prompt::{
    TermEvent::*, confirm_answer, edit_again_answer, pick_answer, read_secret_line, settle,
};
use std::time::Duration;

#[test]
fn confirm_ignores_queued_and_pasted_input() {
    assert!(!confirm_answer(&[Paste("y\n".into()), Enter]));
    assert!(!confirm_answer(&[
        Paste("y".into()),
        Key('y'),
        Paste("x".into()),
        Enter
    ]));
    assert!(confirm_answer(&[Key('y'), Enter]));
    assert!(confirm_answer(&[Key('Y'), Enter]));
    assert!(!confirm_answer(&[Key('y'), Key('e'), Key('s'), Enter]));
    assert!(!confirm_answer(&[Enter]));
    assert!(confirm_answer(&[Key('n'), Backspace, Key('y'), Enter]));
    assert!(!confirm_answer(&[Key('y'), Other, Enter]));
    assert!(!confirm_answer(&[Key('y')]));
}

#[test]
fn pasted_text_is_never_part_of_the_answer() {
    assert!(!confirm_answer(&[Paste("y".into()), Enter]));
    assert!(!confirm_answer(&[Paste("y".into()), Key('y'), Enter]));
    assert!(!confirm_answer(&[Key('y'), Paste("".into()), Enter]));
}

#[test]
fn enter_arriving_in_a_burst_is_not_an_answer() {
    let ms = Duration::from_millis;
    let min = Some(ms(15));
    let mut burst = vec![(Key('y'), ms(900)), (Enter, ms(1))];
    assert!(!confirm_answer(&settle(&mut burst, min)));
    let mut typed = vec![(Key('y'), ms(900)), (Enter, ms(300))];
    assert!(confirm_answer(&settle(&mut typed, min)));
    // Secrets accept pasted lines: no gap rule.
    let mut burst = vec![(Key('y'), ms(900)), (Enter, ms(1))];
    assert!(read_secret_line(&settle(&mut burst, None)).is_some());
    let mut burst = vec![(Key('1'), ms(900)), (Enter, ms(1))];
    assert_eq!(pick_answer(&settle(&mut burst, min), 3), None);
}

#[test]
fn settle_leaves_nothing_behind_in_its_source() {
    let mut src = vec![
        (Key('s'), Duration::from_millis(100)),
        (Paste("secret".into()), Duration::from_millis(100)),
        (Enter, Duration::from_millis(100)),
    ];
    let out = settle(&mut src, None);
    assert_eq!(out, vec![Key('s'), Paste("secret".into()), Enter]);
    assert!(src.iter().all(|(e, _)| *e == Other));
}

#[test]
fn debug_never_shows_what_was_typed() {
    let shown = format!("{:?} {:?}", Paste("hunter2".into()), Key('x'));
    assert!(!shown.contains("hunter2") && !shown.contains('x'));
}

#[test]
fn secret_line_accepts_paste_and_backspace() {
    let s = read_secret_line(&[Key('a'), Paste("bc".into()), Backspace, Enter]).unwrap();
    assert_eq!(s.as_str(), "ab");
    assert!(read_secret_line(&[Key('a')]).is_none());
}

#[test]
fn pick_answer_is_a_number_in_range() {
    assert_eq!(pick_answer(&[Key('2'), Enter], 3), Some(1));
    assert_eq!(pick_answer(&[Key('1'), Key('0'), Enter], 10), Some(9));
    assert_eq!(pick_answer(&[Key('4'), Enter], 3), None);
    assert_eq!(pick_answer(&[Key('0'), Enter], 3), None);
    assert_eq!(pick_answer(&[Paste("1".into()), Enter], 3), None);
    assert_eq!(pick_answer(&[Enter], 3), None);
}

mod pick_line {
    use klavo::agent::AgentKey;
    use klavo::cli::prompt::{TerminalPrompt, pick_line};
    use klavo::key::FoundKey;

    fn found(comment: &str) -> FoundKey {
        FoundKey {
            agent: 0,
            key: AgentKey {
                blob: vec![1, 2, 3],
                comment: comment.into(),
            },
        }
    }

    #[test]
    fn line_has_number_fingerprint_comment_and_agent() {
        let k = found("work laptop");
        let line = pick_line(2, &k, "1Password (/tmp/agent.sock)");
        assert_eq!(
            line,
            format!(
                "  2) {} work laptop (1Password (/tmp/agent.sock))",
                k.key.fingerprint()
            )
        );
    }

    #[test]
    fn line_escapes_every_part() {
        let k = found("evil\x1b[2J");
        let line = pick_line(1, &k, "agent\x07\u{202e}");
        assert!(!line.contains('\x1b') && !line.contains('\x07') && !line.contains('\u{202e}'));
        assert!(line.contains("evil\\u{1B}[2J"));
        assert!(line.contains("agent\\u{7}\\u{202E}"));
    }

    #[test]
    fn newline_in_a_comment_cannot_forge_a_line() {
        let k = found("a\n  2) SHA256:abc trusted\tx");
        let line = pick_line(1, &k, "agent\nsecond");
        assert!(!line.contains('\n') && !line.contains('\t'));
    }

    #[test]
    fn terminal_prompt_takes_agent_labels() {
        let _ = TerminalPrompt::new(vec!["a".into()]);
    }
}

#[test]
fn edit_again_is_yes_unless_n_is_typed() {
    assert!(edit_again_answer(&[Enter]));
    assert!(edit_again_answer(&[Key('y'), Enter]));
    assert!(edit_again_answer(&[Paste("n".into()), Enter]));
    assert!(!edit_again_answer(&[Key('n'), Enter]));
    assert!(!edit_again_answer(&[Key('N'), Enter]));
    assert!(edit_again_answer(&[Key('n'), Backspace, Enter]));
}
