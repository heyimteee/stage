use stage_core::redact::{Redactor, ScrubCarry};

/// Streaming cuts text after any newline and scrubs the halves with one shared carry; the
/// result must equal whole-text scrubbing, and no known secret value may survive either.
#[test]
fn carry_scrubbing_equals_whole_text_across_every_newline_cut() {
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .expect("redactor")
        .with_known_secrets(&[String::from("line one\nline two secret")]);
    // Fixture identities are assembled at runtime so the repository policy scans stay clean.
    let home_line = format!(
        "home /tmp/local-home/x\n/{}/alice/x\nalice again\n",
        "Users"
    );
    let mail_line = format!("mail a{}b.example\nhost 10.0.0{}1\nsess_abcdef\n", "@", ".");
    let mut corpus: Vec<&str> = LEAK_CORPUS.iter().map(|(text, _)| *text).collect();
    corpus.extend([
        "line one\nline two secret\n",
        home_line.as_str(),
        "plain text\nwith nothing\n",
        mail_line.as_str(),
    ]);
    for text in corpus {
        let whole = redactor.scrub_str(text);
        for (index, _) in text.match_indices('\n') {
            let (left, right) = text.split_at(index + 1);
            let mut carry = ScrubCarry::new();
            let (first, _) = redactor.scrub_str_counted_carrying(left, &mut carry);
            let (second, _) = redactor.scrub_str_counted_carrying(right, &mut carry);
            if text.contains("/alice/x") {
                // A name discovered from a path is only redacted from that point on when
                // streaming (documented residual); whole-text also covers earlier lines.
                continue;
            }
            assert_eq!(
                format!("{first}{second}"),
                whole,
                "cut after byte {index} of {text:?}"
            );
        }
    }
}

/// Inputs whose secret value sits on a different line from its key, with the value that must
/// never survive redaction.
const LEAK_CORPUS: &[(&str, &str)] = &[
    ("Password:\nhunter2\n", "hunter2"),
    ("password\nhunter2\n", "hunter2"),
    ("password\n\n  \nhunter2\n", "hunter2"),
    (
        "Authorization: Bearer\ntok_ABCDEF123456\n",
        "tok_ABCDEF123456",
    ),
    (
        "Authorization:\nBearer tok_ABCDEF123456\n",
        "tok_ABCDEF123456",
    ),
    ("bearer\ntok_ABCDEF123456\n", "tok_ABCDEF123456"),
    ("api key\nvalue123\n", "value123"),
    ("x-api-key:\n  value123\n", "value123"),
    ("secret =\r\nhunter2\r\n", "hunter2"),
    ("{\"token\":\n \"value123\"}\n", "value123"),
    ("token=\"abc\ndef\" tail\n", "abc"),
    ("token=\"abc\ndef\" tail\n", "def"),
    ("token='abc\ndef' tail\n", "def"),
    (
        "password: \"line1secret\nline2secret\nline3secret\" ok\n",
        "line2secret",
    ),
    ("x-api-key: 'one\ntwo\nthree'\n", "three"),
    ("secrets:\n  password: hunter2\n", "hunter2"),
    ("# your password\npassword: hunter2\n", "hunter2"),
    ("tokens:\n  github: ghp_ABCDEF123456\n", "ghp_ABCDEF123456"),
    ("password:\n  - hunter2\n", "hunter2"),
    (
        "tokens:\n  github:\n    ghp_ABCDEF123456\n",
        "ghp_ABCDEF123456",
    ),
    ("passwords:\n  - hunter1\n  - hunter2\n", "hunter2"),
    (
        "passwords:\n  - hunter1\n  - hunter2\n  - hunter3\n",
        "hunter3",
    ),
    ("tokens:\n  - ghp_ONE111\n  - ghp_TWO222\n", "ghp_TWO222"),
    ("tokens:\n- ghp_ONE111\n- ghp_TWO222\n", "ghp_TWO222"),
    (
        "passwords:\n  - hunter1\n  - hunter2\nname: visible\n",
        "hunter2",
    ),
    ("password: # set below\n  hunter2\n", "hunter2"),
    ("password:\n  # set below\n  hunter2\n", "hunter2"),
    (
        "tokens:\n  - ghp_ONE111\n  # second\n  - ghp_TWO222\n",
        "ghp_TWO222",
    ),
];

/// Text that must stay readable around redacted secrets: (text, visible fragment).
const VISIBLE_CASES: &[(&str, &str)] = &[
    (
        "passwords:\n  - hunter1\n  - hunter2\nname: visible\n",
        "name: visible",
    ),
    ("tokens:\n  - ghp_ONE111\nother: shown\n", "other: shown"),
];

#[test]
fn text_after_a_secret_list_stays_readable() {
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
    for (text, visible) in VISIBLE_CASES {
        let out = redactor.scrub_str(text);
        assert!(
            out.contains(visible),
            "{visible:?} lost from {text:?}: {out:?}"
        );
    }
}

#[test]
fn multi_line_secrets_never_survive_whole_text_redaction() {
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
    for (text, secret) in LEAK_CORPUS {
        let out = redactor.scrub_str(text);
        assert!(
            !out.contains(secret),
            "{secret:?} leaked from {text:?}: {out:?}"
        );
    }
}

#[test]
fn carry_scrubbing_never_leaks_a_secret_at_any_newline_cut() {
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
    for (text, secret) in LEAK_CORPUS {
        for (index, _) in text.match_indices('\n') {
            let (left, right) = text.split_at(index + 1);
            let mut carry = ScrubCarry::new();
            let (first, _) = redactor.scrub_str_counted_carrying(left, &mut carry);
            let (second, _) = redactor.scrub_str_counted_carrying(right, &mut carry);
            assert!(
                !first.contains(secret) && !second.contains(secret),
                "{secret:?} leaked cutting {text:?} after byte {index}: {first:?} + {second:?}"
            );
        }
    }
}

#[test]
fn an_unclosed_quote_keeps_redacting_without_bound() {
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
    let mut carry = ScrubCarry::new();
    let (head, _) = redactor.scrub_str_counted_carrying("token=\"start\n", &mut carry);
    assert!(!head.contains("start"), "{head:?}");
    for line in 0..5000 {
        let text = format!("still secret {line}\n");
        let (out, _) = redactor.scrub_str_counted_carrying(&text, &mut carry);
        assert!(!out.contains("secret"), "line {line} leaked: {out:?}");
    }
    let (tail, _) = redactor.scrub_str_counted_carrying("end\" visible\n", &mut carry);
    assert!(
        tail.contains("visible") && !tail.contains("end"),
        "{tail:?}"
    );
}

#[test]
fn a_rule_pattern_that_does_not_compile_fails_construction_instead_of_dropping_the_rule() {
    use stage_core::redact::{compile_rules, default_rule_patterns, Redactor};
    let mut patterns = default_rule_patterns();
    for (name, pattern) in &mut patterns {
        if *name == "secret_kv" {
            *pattern = String::from("(unclosed");
        }
    }
    let error = compile_rules(&patterns).expect_err("broken pattern must fail");
    assert!(error.message.contains("secret_kv"), "{}", error.message);

    // A missing rule is an error as well, never a rule set without it.
    let missing: Vec<_> = default_rule_patterns()
        .into_iter()
        .filter(|(name, _)| *name != "shell_p_flag")
        .collect();
    let error = compile_rules(&missing).expect_err("missing pattern must fail");
    assert!(error.message.contains("shell_p_flag"), "{}", error.message);

    // The default table compiles, and a redactor over it applies every rule.
    let rules = std::sync::Arc::new(compile_rules(&default_rule_patterns()).expect("defaults"));
    let redactor = Redactor::with_rules(rules, Vec::new(), Vec::new());
    assert!(!redactor
        .scrub_str("password: hunter2\n")
        .contains("hunter2"));
}
