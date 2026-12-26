// Redaction corpus: the fixed target defined by docs/plan/areas/redaction-contract.md.
//
// No inner attributes or `//!` docs: `stage-platform` includes this file to sweep every
// byte cut offset through its private streaming redactor. Add to the
// `stream_redaction_tests` module in crates/stage-platform/src/evidence_archive.rs
// (adapt helper names to the real ones):
//
//     mod corpus {
//         include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../stage-core/tests/redaction_corpus.rs"));
//     }
//     #[test]
//     fn redaction_corpus_matrix_covers_every_case_at_every_stream_cut_offset() {
//         let redactor = corpus::corpus_redactor().expect("corpus redactor");
//         let mut failures = Vec::new();
//         let all = corpus::LEAK_CASES.iter().map(|(n, i, s)| (n, i, s, true))
//             .chain(corpus::KEEP_CASES.iter().map(|(n, i, s)| (n, i, s, false)));
//         for (name, input, needles, leak) in all {
//             for offset in 0..=input.len() {
//                 let text = text_with_candidate_at(input, offset);
//                 let streamed = stream(&text, &redactor, STREAM_MAX_PENDING_BYTES_DEFAULT)
//                     .expect("stream");
//                 if streamed != redactor.scrub_str(&text) {
//                     failures.push(format!("{name}@{offset}: streamed != whole"));
//                 }
//                 for needle in needles.iter() {
//                     if streamed.contains(needle) == *leak {
//                         failures.push(format!("{name}@{offset}: {needle:?}"));
//                     }
//                 }
//             }
//         }
//         assert!(failures.is_empty(), "{}", failures.join("\n"));
//     }
//
// Fixture token prefixes are split with `concat!` so push protection does not flag fake
// tokens. Home-path fixtures should use the repository's sanctioned fixture mechanism.

use stage_core::redact::{Redactor, ScrubCarry};

/// Redactor every corpus case runs through.
pub fn corpus_redactor() -> Result<Redactor, stage_core::error::StageError> {
    Ok(
        Redactor::for_single_user("stage-user", "/tmp/stage-home")?.with_known_secrets(&[
            String::from("Kn0wn-Secr3t-Value"),
            String::from("line one\nline two secret"),
        ]),
    )
}

/// (name, input, secret substrings that must be absent from every output)
pub const LEAK_CASES: &[(&str, &str, &[&str])] = &[
    // Shallow temp paths and identities inside a kept suffix (rules v8)
    (
        "temp_var_folders_root",
        "TMPDIR=/var/folders/qz/x7yy8800zz/T/\nls /private/var/folders/qz\n",
        &["x7yy8800zz", "folders/qz"],
    ),
    (
        "temp_suffix_identities",
        concat!("/tmp/build/", "Users", "/carol/x\n/private/var/folders/qz/x7yy8800zz/T/r/", "home", "/dave/y\n"),
        &["carol", "dave"],
    ),
    // Temp roots: the root and its first component are redacted (rules v7)
    (
        "temp_root_component",
        "read journal /tmp/stg-ab12cd/xdg/state/stage/journal.jsonl: Permission denied\n/private/var/folders/qz/x7yy8800zz/T/run-k9k9/out.log\n",
        &["stg-ab12cd", "qz/x7yy8800zz", "run-k9k9"],
    ),
    // `login` after any command word, and `=`-style boundaries (rules v6)
    (
        "shell_p_registry_login_variants",
        "buildah login -p BuildahX r.example.com\nnerdctl login -p NerdX r.example.com\naz acr login -n reg -u u -p AcrX\ncrane auth login -u u -p CraneX r.example.com\nskopeo login -p SkopeoX r.example.com\n",
        &["BuildahX", "NerdX", "AcrX", "CraneX", "SkopeoX"],
    ),
    ("shell_p_after_equals", "CMD=mysql -pEqX db\n", &["EqX"]),
    // `-p` password flag forms the narrowed v4 rule missed (rules v5)
    ("shell_p_docker_exec", "$ docker exec -it db mysql -uroot -pS3cretX\n", &["S3cretX"]),
    ("shell_p_trace_prompt", "+ mysql -pTr4ceX appdb\n% MYSQL -pZshX\n", &["Tr4ceX", "ZshX"]),
    ("shell_p_host_prompt", "deploy@buildbox:~$ mysql -pPr0mptX appdb\n", &["Pr0mptX"]),
    ("shell_p_dockerfile_run", "RUN mysql -pRunPw1X appdb\n", &["RunPw1X"]),
    ("shell_p_sudo_user", "sudo -u app mysql -pSud0X appdb\n", &["Sud0X"]),
    ("shell_p_bash_c", concat!("bash -", "c \"mysql -pBashCX appdb\"\n"), &["BashCX"]),
    ("shell_p_podman_login", "podman login -u deploy -p PodPw9X registry.example.com\n", &["PodPw9X"]),
    // Free-text key/value
    ("kv_colon", "password: hunter2\n", &["hunter2"]),
    ("kv_quoted_space", "PASSWORD='hun ter2' next\n", &["hun ter2"]),
    ("kv_tab", "secret\thunter2\n", &["hunter2"]),
    ("kv_two_on_line", "token=aaa111 password=bbb222\n", &["aaa111", "bbb222"]),
    ("kv_value_then_comment", "password: \"hunter2\" # rotate monthly\n", &["hunter2"]),
    ("kv_key_next_line", "Password:\nhunter2\n", &["hunter2"]),
    ("kv_key_blank_lines", "token \n\n   \n\t\nhunter2\n", &["hunter2"]),
    ("kv_key_crlf", "secret =\r\nhunter2\r\n", &["hunter2"]),
    ("kv_comment_then_key", "# set your password\npassword: hunter2\n", &["hunter2"]),
    ("kv_comment_only_value", "password: # set below\n  hunter2\n", &["hunter2"]),
    ("hash_value_env", "PASSWORD=#Xy9abc\n", &["Xy9abc"]),
    ("hash_value_kv", "token: #abc123\n", &["abc123"]),
    ("hash_value_next_line", "password:\n  #hunter2\n", &["hunter2"]),
    ("block_header_token", "password: >5\n", &[">5"]),
    // Quoted values
    (
        "quoted_multiline_dq",
        "token=\"abc one\ndef two three\nghi four\" tail\n",
        &["abc one", "def two three", "ghi four"],
    ),
    ("quoted_multiline_sq", "password: 'alpha1\nbeta2\ngamma3' tail\n", &["alpha1", "beta2", "gamma3"]),
    (
        "quoted_unterminated",
        "token=\"start-secret\nmiddle-secret\nend-secret\n",
        &["start-secret", "middle-secret", "end-secret"],
    ),
    (
        "quoted_value_next_line",
        "password:\n  \"multi word\nsecond line\" ok\n",
        &["multi word", "second line"],
    ),
    // YAML-ish
    ("yaml_nested_map", "secrets:\n  db:\n    password: hunter2\n", &["hunter2"]),
    (
        "yaml_nested_three_levels",
        "app:\n  auth:\n    tokens:\n      github: GH-TOKEN-VALUE-1\n",
        &["GH-TOKEN-VALUE-1"],
    ),
    (
        "yaml_key_only_chain",
        "secrets:\n  primary:\n    nested:\n      value-xyz-123\n",
        &["value-xyz-123"],
    ),
    ("yaml_list_one", "password:\n  - hunter2\n", &["hunter2"]),
    ("yaml_list_two", "passwords:\n  - alpha-pass-1\n  - beta-pass-2\n", &["alpha-pass-1", "beta-pass-2"]),
    (
        "yaml_list_three_deep",
        "config:\n  tokens:\n      - tok-one-111\n      - tok-two-222\n      - tok-three-333\n",
        &["tok-one-111", "tok-two-222", "tok-three-333"],
    ),
    (
        "yaml_list_then_key",
        "api_keys:\n  - key-aaa-111\n  - key-bbb-222\nname: demo\n",
        &["key-aaa-111", "key-bbb-222"],
    ),
    ("yaml_list_of_maps", "secrets:\n  - name: db\n    value: hunter2\n", &["hunter2"]),
    ("k8s_env_list", "env:\n  - name: DB_PASSWORD\n    value: hunter2\n", &["hunter2"]),
    (
        "yaml_block_scalar_password",
        "password: |\n  first-line-pw\n  second-line-pw\nnext: 1\n",
        &["first-line-pw", "second-line-pw"],
    ),
    (
        "yaml_block_scalar_private_key",
        "private_key: >\n  MIIEvQIBADANBgkq\n  hkiG9w0BAQEFAASC\n",
        &["MIIEvQIBADANBgkq", "hkiG9w0BAQEFAASC"],
    ),
    // JSON as text
    ("json_pretty_next_line", "{\n  \"password\":\n    \"hunter2\"\n}\n", &["hunter2"]),
    ("json_inline", "{\"client_secret\":\"cs-abc-123\",\"ok\":true}\n", &["cs-abc-123"]),
    ("json_escaped_newline_kv", "{\"log\":\"password:\\nhunter2\"}\n", &["hunter2"]),
    (
        "json_escaped_newline_bearer",
        "{\"log\":\"Authorization: Bearer\\ntok_ABCDEF123456\"}\n",
        &["ABCDEF123456"],
    ),
    ("json_escaped_newline_api_key", "{\"log\":\"api key:\\n  value123abc\"}\n", &["value123abc"]),
    ("json_escaped_crlf", "{\"log\":\"secret =\\r\\nhunter2\"}\n", &["hunter2"]),
    // INI
    (
        "ini_sections",
        "[client]\nuser = app\npassword = hunter2\n[server]\nport = 3306\n",
        &["hunter2"],
    ),
    // Env dumps
    (
        "env_dump",
        concat!(
            "HOME=/tmp/x\nDB_PASSWORD=hunter2\nGITHUB_TOKEN=GHTOKVAL123\n",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfi", "CYEXAMPLEKEY\n"
        ),
        &["hunter2", "GHTOKVAL123", "wJalrXUtnFEMI"],
    ),
    ("env_export_quoted", "export DB_PASSWORD=\"hun ter2\"\n", &["hun ter2"]),
    ("env_pass_pwd", "DB_PASS=hunter2\nMYSQL_PWD=hunter3\n", &["hunter2", "hunter3"]),
    ("env_service_api_key", "SERVICE_API_KEY=plainvalue123\n", &["plainvalue123"]),
    (
        "env_aws_access_key_id",
        concat!("AWS_ACCESS_KEY_ID=AKIA", "IOSFODNN7EXAMPLE\n"),
        &[concat!("AKIA", "IOSFODNN7EXAMPLE")],
    ),
    // HTTP headers
    ("http_bearer", "Authorization: Bearer tok_ABCDEF123456\n", &["ABCDEF123456"]),
    ("http_bearer_split", "Authorization: Bearer\ntok_ABCDEF123456\n", &["ABCDEF123456"]),
    (
        "http_bearer_split_crlf_blank",
        "Authorization: Bearer\r\n\r\ntok_ABCDEF123456\r\n",
        &["ABCDEF123456"],
    ),
    ("http_auth_then_bearer_line", "Authorization:\nBearer tok_ABCDEF123456\n", &["ABCDEF123456"]),
    ("http_proxy_auth", "Proxy-Authorization: Bearer tok_PROXY12345\n", &["PROXY12345"]),
    ("http_basic", "Authorization: Basic ZGVwbG95Omh1bnRlcjI=\n", &["ZGVwbG95Omh1bnRlcjI"]),
    ("http_basic_split", "Authorization:\n  Basic ZGVwbG95Omh1bnRlcjI=\n", &["ZGVwbG95Omh1bnRlcjI"]),
    ("http_cookie", "Cookie: sid=cookieval123; theme=dark\n", &["cookieval123"]),
    ("http_set_cookie", "Set-Cookie: session_id=sessval456; Path=/; HttpOnly\n", &["sessval456"]),
    ("http_x_api_key", "X-Api-Key: xak-123456\n", &["xak-123456"]),
    ("http_x_api_key_next_line", "x-api-key:\n  value123abc\n", &["value123abc"]),
    ("http_x_auth_token", "X-Auth-Token: xat-987654\n", &["xat-987654"]),
    // URLs
    ("url_userinfo_fqdn", concat!("https://deploy:Zq9!Lm7#Tx", "@", "git.example.com/r.git\n"), &["Zq9!Lm7"]),
    ("url_userinfo_short_host", "postgres://app:s3cretpw@db:5432/app\n", &["s3cretpw"]),
    ("url_query_token", "GET https://api.example.com/v1?access_token=qtok123&page=2\n", &["qtok123"]),
    ("url_query_api_key", "https://maps.example.com/q?api_key=qkey456\n", &["qkey456"]),
    (
        "url_presigned_signature",
        "https://bucket.example.com/o?X-Amz-Signature=abcdef0123456789\n",
        &["abcdef0123456789"],
    ),
    ("url_git_token_userinfo", concat!("https://x-access-token:ghs_abc123", "@", "github.com/o/r\n"), &["ghs_abc123"]),
    // Key material and vendor tokens
    (
        "pem_rsa",
        concat!(
            "-----BEGIN RSA PRIV", "ATE KEY-----\nMIIEowIBAAKCAQEA7bqT\nXk2pLq9vY8wZ3rT\n",
            "-----END RSA PRIV", "ATE KEY-----\n"
        ),
        &["MIIEowIBAAKCAQEA7bqT", "Xk2pLq9vY8wZ3rT"],
    ),
    (
        "pem_openssh",
        concat!(
            "-----BEGIN OPENSSH PRIV", "ATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\n",
            "-----END OPENSSH PRIV", "ATE KEY-----\n"
        ),
        &["b3BlbnNzaC1rZXktdjEAAAA"],
    ),
    (
        "aws_secret_kv",
        concat!("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfi", "CYEXAMPLEKEY\n"),
        &["wJalrXUtnFEMI"],
    ),
    (
        "github_token_bare",
        concat!("cloned with gh", "p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n"),
        &["A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"],
    ),
    (
        "github_pat_bare",
        concat!("using github", "_pat_11ABCDEFG0123456789_abcdefghijklmnop\n"),
        &["11ABCDEFG0123456789_abcdefghijklmnop"],
    ),
    ("slack_token_bare", concat!("posted with xox", "b-123456789012-abcdefghijkl\n"), &["123456789012-abcdefghijkl"]),
    ("sk_key_bare", "using sk-live-abcdef123456 for billing\n", &["abcdef123456"]),
    (
        "jwt_bare",
        concat!(
            "id eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            ".dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk\n"
        ),
        &["eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"],
    ),
    (
        "jwt_after_bearer",
        concat!("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxIn0.c2lnbmF0dXJl\n"),
        &["eyJzdWIiOiIxIn0"],
    ),
    // Configured known secrets
    ("known_secret_inline", "value=Kn0wn-Secr3t-Value end\n", &["Kn0wn-Secr3t-Value"]),
    ("known_secret_multiline", "line one\nline two secret\n", &["line one", "line two secret"]),
    ("known_secret_crlf", "line one\r\nline two secret\r\n", &["line one", "line two secret"]),
    // Shell transcripts
    (
        "shell_password_flag",
        "$ tool --password hunter2 --verbose\n$ tool --password=hunter3\n",
        &["hunter2", "hunter3"],
    ),
    (
        "shell_curl_header",
        "$ curl -H 'Authorization: Bearer tok_CURL12345' https://api.example.com\n",
        &["CURL12345"],
    ),
    ("shell_curl_user", "$ curl -u admin:curlpass99 https://api.example.com\n", &["curlpass99"]),
    (
        "shell_short_p_flag",
        "$ mysql -u root -pmysqlpw77 appdb\n$ docker login -u deploy -p dockerpw88 registry.example.com\n",
        &["mysqlpw77", "dockerpw88"],
    ),
    ("shell_netrc", "machine api.example.com login deploy password netrcpw55\n", &["netrcpw55"]),
    (
        "kubectl_literal",
        "kubectl create secret generic db --from-literal=password=kubepw66\n",
        &["kubepw66"],
    ),
    // Identities
    (
        "home_path_user",
        concat!("/", "Users", "/alice/Library/Keychains/login.keychain\n"),
        &["alice"],
    ),
    ("home_path_then_name", concat!("/", "home", "/bob/.ssh/id_rsa\nlast login bob\n"), &["bob"]),
    (
        "private_ip_email",
        concat!("connect 10.", "20.30.40 as ops", "@", "example.com\n"),
        &[concat!("10.", "20.30.40"), concat!("ops", "@", "example.com")],
    ),
    ("configured_account", "stage-user ran the job\n", &["stage-user"]),
];

/// (name, input, text that must survive in every output)
pub const KEEP_CASES: &[(&str, &str, &[&str])] = &[
    (
        "temp_path_suffix_and_separator",
        "read journal /tmp/stg-ab12cd/xdg/state/stage/journal.jsonl: Permission denied\nopen /private/tmp/stg-ab12cd/config/stage.toml (os error 13)\n/private/var/folders/qz/x7yy8800zz/T/run-k9k9/out.log\n",
        &[
            "<TMP>/xdg/state/stage/journal.jsonl: Permission denied",
            "<TMP>/config/stage.toml (os error 13)",
            "<TMP>/out.log",
        ],
    ),
    (
        "mkdir_p_after_login_word",
        "Login items changed; run mkdir -p /opt/stage-cache\n",
        &["/opt/stage-cache"],
    ),
    (
        "remediation_csrutil",
        concat!(
            "Boot into Recovery, open Terminal and run: csr",
            "util disable\n",
            "Then restart and run: stage doctor --deep\n"
        ),
        &[concat!("csr", "util disable"), "stage doctor --deep"],
    ),
    (
        "remediation_sip_enable",
        concat!(
            "To restore protection run csr",
            "util enable from Recovery.\n"
        ),
        &[concat!("csr", "util enable")],
    ),
    (
        "prose_password_sentence_end",
        "If login fails, reset the password.\nContact the admin.\n",
        &["reset the password.", "Contact the admin."],
    ),
    (
        "prose_token_sentence_end",
        "Rotate the API token.\nThen rerun the job.\n",
        &["Then rerun the job."],
    ),
    (
        "shared_path",
        concat!("/", "Users", "/Shared/stage/runs/run-1/workspace\n"),
        &[concat!("/", "Users", "/Shared/stage/runs/run-1/workspace")],
    ),
    (
        "system_paths",
        "/opt/homebrew/bin/stage\n/Library/LaunchDaemons/dev.stage.helper.plist\n",
        &[
            "/opt/homebrew/bin/stage",
            "/Library/LaunchDaemons/dev.stage.helper.plist",
        ],
    ),
    (
        "error_code_json",
        "{\"code\":\"harness.evidence_integrity_failed\",\"integrity\":\"not_checked\"}\n",
        &["harness.evidence_integrity_failed", "not_checked"],
    ),
    (
        "list_end_restores",
        "tokens:\n  - T0K-ONE-1\nname: demo-app\n",
        &["name: demo-app"],
    ),
    (
        "quote_close_restores",
        "token=\"a1\nb2\" visible-tail\n",
        &["visible-tail"],
    ),
    (
        "pending_satisfied_restores",
        "password:\n  hunter2\nmode: twin\n",
        &["mode: twin"],
    ),
    (
        "ini_after_secret",
        "[client]\npassword = hunter2\n[server]\nport = 3306\n",
        &["[server]", "port = 3306"],
    ),
    (
        "pem_end_restores",
        concat!(
            "-----BEGIN OPENSSH PRIV",
            "ATE KEY-----\nb3BlbnNzaC1rZXktdjE\n",
            "-----END OPENSSH PRIV",
            "ATE KEY-----\nfingerprint check ok\n"
        ),
        &["fingerprint check ok"],
    ),
    (
        "commands",
        "stage up --profile default\nstage run -- ./tests/smoke.sh\n",
        &[
            "stage up --profile default",
            "stage run -- ./tests/smoke.sh",
        ],
    ),
    (
        "run_ids",
        "run run-20261225-0001 finished: verdict pass\n",
        &["run-20261225-0001", "verdict pass"],
    ),
    (
        "http_non_auth_headers",
        "Content-Type: application/json\nAccept: */*\n",
        &["Content-Type: application/json", "Accept: */*"],
    ),
];

/// Scrub `input` as consecutive blocks cut at `cuts` (ascending byte offsets), threading one
/// carry, the way the streaming redactor does.
fn scrub_in_blocks(redactor: &Redactor, input: &str, cuts: &[usize]) -> String {
    let mut carry = ScrubCarry::new();
    let mut out = String::new();
    let mut start = 0;
    for &cut in cuts.iter().chain(std::iter::once(&input.len())) {
        let (block, _) = redactor.scrub_str_counted_carrying(&input[start..cut], &mut carry);
        out.push_str(&block);
        start = cut;
    }
    out
}

fn newline_cuts(input: &str) -> Vec<usize> {
    input
        .match_indices('\n')
        .map(|(index, _)| index + 1)
        .filter(|cut| *cut < input.len())
        .collect()
}

#[test]
fn redaction_corpus_matrix_covers_every_case_at_every_newline_cut(
) -> Result<(), stage_core::error::StageError> {
    let redactor = corpus_redactor()?;
    let mut failures = Vec::new();
    let cases = LEAK_CASES
        .iter()
        .map(|(name, input, needles)| (*name, *input, *needles, true))
        .chain(
            KEEP_CASES
                .iter()
                .map(|(name, input, needles)| (*name, *input, *needles, false)),
        );
    for (name, input, needles, leak) in cases {
        let whole = redactor.scrub_str(input);
        let cuts = newline_cuts(input);
        let mut outputs = vec![(String::from("whole"), whole.clone())];
        for cut in &cuts {
            outputs.push((
                format!("cut@{cut}"),
                scrub_in_blocks(&redactor, input, &[*cut]),
            ));
        }
        outputs.push((
            String::from("every-line"),
            scrub_in_blocks(&redactor, input, &cuts),
        ));
        for (label, output) in &outputs {
            if *output != whole {
                failures.push(format!(
                    "{name} [{label}]: streamed != whole: {output:?} vs {whole:?}"
                ));
            }
            for needle in needles {
                let present = output.contains(needle);
                if leak && present {
                    failures.push(format!("{name} [{label}]: leaked {needle:?} in {output:?}"));
                }
                if !leak && !present {
                    failures.push(format!(
                        "{name} [{label}]: over-redacted {needle:?} in {output:?}"
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} redaction corpus failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
    Ok(())
}
