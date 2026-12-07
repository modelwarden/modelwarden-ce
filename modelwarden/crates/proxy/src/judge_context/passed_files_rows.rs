//! Rows for hydration gaps 1 and 3 (review #20188; dry cases
//! `C3-passed-file-to-python` and `C9-learned-ask-rejudged-after-clearance`):
//! the files a call passes to a program, which no reader rule names, are
//! found ([`files_passed_by_command`]) without guessing at words that are not
//! files, standard input, headers, cookies or configs. Every path is inert
//! (`/var/tmp/mw-example/…`, `example.test`).

use serde_json::json;

use super::*;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "passed-files".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn passed(command: &str) -> Vec<String> {
    let facts = mw_core::command_facts::FactsCache::new();
    files_passed_by_command(&bash(command), &facts)
}

#[test]
fn an_interpreter_scripts_data_operands_are_passed_files() {
    let cases: [(&str, &[&str]); 6] = [
        // The dry case's shape.
        (
            "python3 /var/tmp/mw-example/tools/convert.py /var/tmp/mw-example/data/input.csv",
            &["/var/tmp/mw-example/data/input.csv"],
        ),
        (
            "python3 tools/convert.py data/input.csv out/report.json",
            &["data/input.csv", "out/report.json"],
        ),
        ("node build.mjs --config site.yaml", &["site.yaml"]),
        ("ruby -w gen.rb templates/page.erb", &["templates/page.erb"]),
        // Words that are not files.
        ("python3 manage.py migrate", &[]),
        ("python3 bump.py v1.2.3 --dry-run", &[]),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|(command, want)| passed(command) != *want)
        .map(|(command, want)| format!("{command}: {:?}, wanted {want:?}", passed(command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn inline_code_modules_and_expansions_pass_nothing() {
    for command in [
        "python3 -c 'print(1)' data/input.csv",
        "python3 -m json.tool data/input.json",
        "node -e '1' data/input.json",
        "python3 convert.py \"$IN/input.csv\"",
        "python3 convert.py ~/data/input.csv",
        "python3 convert.py https://example.test/input.csv",
        "python3 convert.py data/*.csv",
        // After a `cd`, a relative word would name another file.
        "cd /var/tmp/mw-example/other && python3 convert.py data/input.csv",
    ] {
        assert_eq!(passed(command), Vec::<String>::new(), "{command}");
    }
}

#[test]
fn curl_and_wget_upload_files_are_passed_files() {
    let cases: [(&str, &[&str]); 12] = [
        // The dry case's shape.
        (
            "curl -s -X POST --data-binary @/var/tmp/mw-example/release.json https://releases.example.test/v1/publish",
            &["/var/tmp/mw-example/release.json"],
        ),
        ("curl -d @body.json https://example.test/x", &["body.json"]),
        ("curl -d@body.json https://example.test/x", &["body.json"]),
        (
            "curl -sSd @body.json https://example.test/x",
            &["body.json"],
        ),
        (
            "curl --data=@body.json https://example.test/x",
            &["body.json"],
        ),
        (
            "curl --json @body.json https://example.test/x",
            &["body.json"],
        ),
        (
            "curl --data-urlencode notes@notes.txt https://example.test/x",
            &["notes.txt"],
        ),
        (
            "curl -F 'file=@dist/app.tar.gz;type=application/gzip' https://example.test/x",
            &["dist/app.tar.gz"],
        ),
        (
            "curl -F 'notes=<notes.txt' https://example.test/x",
            &["notes.txt"],
        ),
        (
            "curl -T dist/app.tar.gz https://example.test/upload/",
            &["dist/app.tar.gz"],
        ),
        (
            "curl --upload-file=dist/app.tar.gz https://example.test/upload/",
            &["dist/app.tar.gz"],
        ),
        (
            "wget --post-file=body.json https://example.test/x",
            &["body.json"],
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|(command, want)| passed(command) != *want)
        .map(|(command, want)| format!("{command}: {:?}, wanted {want:?}", passed(command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn stdin_inline_bodies_headers_cookies_and_configs_are_not_passed_files() {
    for command in [
        "curl -d @- https://example.test/x",
        "curl -T - https://example.test/upload/",
        "curl -d 'a=1&b=2' https://example.test/x",
        "curl --data-raw @literal https://example.test/x",
        "curl --data-urlencode 'q=a@b' https://example.test/x",
        "curl -F name=value https://example.test/x",
        "curl -H @headers.txt https://example.test/x",
        "curl -b cookies.txt https://example.test/x",
        "curl -K curl.conf https://example.test/x",
        "curl -o out.json https://example.test/x",
        "wget --post-data='a=1' https://example.test/x",
    ] {
        assert_eq!(passed(command), Vec::<String>::new(), "{command}");
    }
}
