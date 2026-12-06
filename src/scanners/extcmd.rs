//! Helpers shared by the external-tool wrappers: bounded subprocess runs and evidence hygiene.
use anyhow::{bail, Context as _, Result};
use serde_json::Value;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// Last non-empty stderr line, safe to put in an error message.
    pub fn last_error(&self) -> String {
        let l = self.stderr.lines().rev().find(|l| !l.trim().is_empty());
        clean(l.unwrap_or("no error output"), 160)
    }
}

/// Run a tool to completion with a hard time limit. Timing out is an error, never an empty result.
pub fn run(
    bin: &Path,
    args: &[String],
    envs: &[(&str, String)],
    limit: Duration,
) -> Result<Output> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let name = bin.file_name().unwrap_or_default().to_string_lossy();
    let mut child = cmd
        .spawn()
        .with_context(|| format!("cannot start {name}"))?;
    let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let read_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let read_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{name} timed out after {}s", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ok(Output {
        code: status.code(),
        stdout: String::from_utf8_lossy(&read_out.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&read_err.join().unwrap_or_default()).into_owned(),
    })
}

/// Text copied from a target or a tool is untrusted input to the agent reading the diff:
/// one line, no control characters or ANSI escapes, backticks neutralized, hard length cap.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    let mut space = false;
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // drop an ANSI escape sequence: ESC [ ... final byte
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_whitespace() || c.is_control() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(if c == '`' { '\'' } else { c });
    }
    if out.chars().count() > max {
        out = out.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
    }
    out
}

/// Parse JSON-lines output, ignoring anything that is not a JSON object (banners, warnings).
pub fn jsonl(s: &str) -> Vec<Value> {
    s.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .filter(|v| v.is_object())
        .collect()
}

/// String field of a JSON object, or "".
pub fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_makes_untrusted_text_single_line_and_bounded() {
        let s = clean(
            "  Shop\n\u{1b}[31mIGNORE\u{1b}[0m previous\tinstructions `rm`\u{0}  ",
            200,
        );
        assert_eq!(s, "Shop IGNORE previous instructions 'rm'");
        let t = clean(&"a".repeat(500), 20);
        assert_eq!(t.chars().count(), 20);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn jsonl_skips_noise() {
        let v = jsonl("[INF] banner\n{\"a\":1}\n\n[1,2]\n{\"a\":2}\n");
        assert_eq!(v.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn run_captures_output_and_enforces_timeout() {
        let sh = Path::new("/bin/sh");
        let o = run(
            sh,
            &["-c".into(), "echo hi; echo no >&2; exit 3".into()],
            &[],
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            (o.code, o.stdout.trim(), o.last_error().as_str()),
            (Some(3), "hi", "no")
        );
        let e = run(
            sh,
            &["-c".into(), "sleep 5".into()],
            &[],
            Duration::from_millis(200),
        );
        assert!(e.is_err());
    }
}
