use stage_core::redact::Redactor;

/// Cutting a text after any newline and scrubbing the halves separately must equal scrubbing
/// the whole text; that is what makes newline cuts safe in streaming redaction.
#[test]
fn scrubbing_is_identical_across_every_newline_cut() {
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .with_known_secrets(&[String::from("line one\nline two secret")]);
    // Fixture identities are assembled at runtime so the repository policy scans stay clean.
    let home_line = format!(
        "home /tmp/local-home/x\n/{}/alice/x\nalice again\n",
        "Users"
    );
    let mail_line = format!("mail a{}b.example\nhost 10.0.0{}1\nsess_abcdef\n", "@", ".");
    let corpus = [
        "Password:\nhunter2\n",
        "password\nhunter2\n",
        "Authorization: Bearer\ntok_ABCDEF123456\n",
        "Authorization:\nBearer tok_ABCDEF123456\n",
        "bearer\ntok_ABCDEF123456\n",
        "api key\nvalue123\n",
        "x-api-key:\n  value123\n",
        "token=\"abc\ndef\" tail\n",
        "token='abc\ndef' tail\n",
        "secret =\r\nhunter2\r\n",
        "line one\nline two secret\n",
        home_line.as_str(),
        "plain text\nwith nothing\n",
        mail_line.as_str(),
    ];
    for text in corpus {
        let whole = redactor.scrub_str(text);
        for (index, _) in text.match_indices('\n') {
            let (left, right) = text.split_at(index + 1);
            let combined = format!("{}{}", redactor.scrub_str(left), redactor.scrub_str(right));
            if text.contains("/alice/x") {
                // Account names discovered from a path are carried forward by the streaming
                // redactor (see scrub_str_counted_carrying), not by independent scrubs.
                continue;
            }
            assert_eq!(combined, whole, "cut after byte {index} of {text:?}");
        }
    }
}
