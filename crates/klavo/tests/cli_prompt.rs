use klavo::cli::prompt::{TermEvent::*, confirm_answer, pick_answer, read_secret_line};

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
    fn terminal_prompt_takes_agent_labels() {
        let _ = TerminalPrompt::new(vec!["a".into()]);
    }
}
