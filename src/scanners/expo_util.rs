//! Helpers shared by the exposure-family scanners (exposure, wellknown, tls, fingerprint, cors,
//! methods, hostheader, buckets, ports, errors). Not a scanner itself.
use super::Context;
use crate::config::Target;
use crate::http::{Request, Response};
use anyhow::{bail, Result};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Fixed token used in probe paths: stable across runs and unlikely to exist on a real site.
pub const CANARY: &str = "q-probe-7f3a9c1e";
/// Reserved TLD (RFC 6761): never resolves, so reflected probes cannot reach a third party.
pub const PROBE_HOST: &str = "q-probe.invalid";

/// Make untrusted text safe for evidence: one line, no control or invisible characters, truncated.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    let (mut n, mut space) = (0, false);
    for c in s.chars() {
        let invisible = matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
        if c.is_control() || c.is_whitespace() || invisible {
            space = n > 0;
            continue;
        }
        if n >= max {
            out.push('…');
            break;
        }
        if space {
            out.push(' ');
            space = false;
            n += 1;
        }
        out.push(c);
        n += 1;
    }
    out
}

/// Keep only characters of a product/version token; anything else ends the token.
pub fn token(s: &str, max: usize) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        .take(max)
        .collect()
}

/// `scheme://authority` of a URL.
pub fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    format!("{scheme}://{auth}")
}

/// Lower-cased hostname of a URL (no port, userinfo or brackets).
pub fn host_of(url: &str) -> String {
    Target::new(url, None).host().to_ascii_lowercase()
}

/// Path of a URL without query or fragment; "/" when empty.
pub fn path_of(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let p = rest.find('/').map(|i| &rest[i..]).unwrap_or("/");
    p.split(['?', '#']).next().unwrap_or("/").to_string()
}

/// Explicit port of a URL, else the scheme default.
pub fn port_of(url: &str) -> u16 {
    let o = origin(url);
    let auth = o.split_once("://").map(|x| x.1).unwrap_or("");
    let auth = auth.rsplit_once('@').map(|x| x.1).unwrap_or(auth);
    let after = auth.rsplit_once(']').map(|x| x.1).unwrap_or(auth);
    after
        .rsplit_once(':')
        .and_then(|x| x.1.parse().ok())
        .unwrap_or(if url.starts_with("http://") { 80 } else { 443 })
}

/// Root page of the target; `Err` when it is unreachable so previous findings are carried.
pub fn root(target: &Target, ctx: &Context) -> Result<Arc<Response>> {
    let r = ctx.fetch(&target.url);
    if r.status == 0 {
        bail!("target unreachable");
    }
    Ok(r)
}

/// Bounded probe GET: no redirects, small body cap, one retry on a network error.
pub fn get(ctx: &Context, url: &str) -> Response {
    send(ctx, Request::get(url).no_redirects().max_bytes(65_536))
}

/// `ctx.send` with one retry on a network error, so a dropped connection does not flap a finding.
pub fn send(ctx: &Context, req: Request) -> Response {
    let r = ctx.send(req.clone());
    if r.status == 0 {
        return ctx.send(req);
    }
    r
}

pub fn content_type(r: &Response) -> String {
    r.header("content-type").unwrap_or("").to_ascii_lowercase()
}

/// True when the response is an HTML document (by header or by leading markup).
pub fn is_html(r: &Response) -> bool {
    if content_type(r).contains("html") {
        return true;
    }
    let head: Vec<u8> = r
        .body
        .iter()
        .take(512)
        .map(u8::to_ascii_lowercase)
        .collect();
    let head = String::from_utf8_lossy(&head);
    let head = head.trim_start_matches(['\u{feff}', ' ', '\n', '\r', '\t']);
    head.starts_with("<!doctype html") || head.starts_with("<html") || head.contains("<head>")
}

/// Text between the first `a` and the following `b`.
pub fn between<'a>(s: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let i = s.find(a)? + a.len();
    let j = s[i..].find(b)? + i;
    Some(&s[i..j])
}

/// `<title>` of an HTML page, cleaned for evidence.
pub fn title(html: &str) -> Option<String> {
    let low = html.to_ascii_lowercase();
    let i = low.find("<title")?;
    let start = low[i..].find('>')? + i + 1;
    let end = low[start..].find("</title")? + start;
    let t = clean(&html[start..end], 80);
    (!t.is_empty()).then_some(t)
}

/// Version-like token (`1.2.3`) that directly follows `marker` in `s`.
pub fn version_after(s: &str, marker: &str) -> Option<String> {
    let i = s.find(marker)? + marker.len();
    let v: String = s[i..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .take(20)
        .collect();
    let v = v.trim_matches('.').to_string();
    v.chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
        .then_some(v)
}

pub fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Seconds since the epoch for a UTC civil date-time.
pub fn epoch(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss
}

/// Parse `YYYY-MM-DDTHH:MM:SS` with `Z` or a numeric offset (RFC 3339).
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let n = |a: usize, z: usize| s.get(a..z)?.parse::<i64>().ok();
    let mut t = epoch(
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    let tail = s[19..].trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if let Some(sign) = tail.chars().next().filter(|c| matches!(c, '+' | '-')) {
        let off = n(s.len() - tail.len() + 1, s.len() - tail.len() + 3)? * 3600
            + n(s.len() - tail.len() + 4, s.len() - tail.len() + 6).unwrap_or(0) * 60;
        t += if sign == '+' { -off } else { off };
    }
    Some(t)
}

/// Stable bucket for "seconds until expiry". `None` when comfortably in the future.
pub fn expiry_bucket(secs_left: i64) -> Option<&'static str> {
    const DAY: i64 = 86_400;
    match secs_left {
        s if s <= 0 => Some("expired"),
        s if s < 7 * DAY => Some("<7d"),
        s if s < 14 * DAY => Some("<14d"),
        s if s < 30 * DAY => Some("<30d"),
        _ => None,
    }
}

/// Word set of a body with digits and the requested path removed, for soft-404 comparison.
fn shape(r: &Response, path: &str) -> BTreeSet<String> {
    let mut text = r.text().to_ascii_lowercase();
    for needle in [path, path.trim_matches('/'), CANARY] {
        if needle.len() > 1 {
            text = text.replace(&needle.to_ascii_lowercase(), " ");
        }
    }
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() > 1 && !w.chars().any(|c| c.is_ascii_digit()))
        .take(4000)
        .map(str::to_string)
        .collect()
}

fn similar(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    union == 0 || inter * 10 >= union * 9
}

/// What the target answers for paths that cannot exist, used to reject soft-404 pages.
pub struct Baseline {
    samples: Vec<(u16, BTreeSet<String>)>,
}

impl Baseline {
    pub fn paths() -> [String; 3] {
        [
            format!("/{CANARY}"),
            format!("/.{CANARY}"),
            format!("/{CANARY}/"),
        ]
    }

    pub fn fetch(ctx: &Context, origin: &str) -> Result<Baseline> {
        let got: Vec<(String, Response)> = Baseline::paths()
            .into_iter()
            .map(|p| {
                let r = get(ctx, &format!("{origin}{p}"));
                (p, r)
            })
            .collect();
        if got.iter().all(|(_, r)| r.status == 0) {
            bail!("target unreachable for baseline requests");
        }
        Ok(Baseline::from(got.iter().map(|(p, r)| (p.as_str(), r))))
    }

    pub fn from<'a>(samples: impl Iterator<Item = (&'a str, &'a Response)>) -> Baseline {
        Baseline {
            samples: samples.map(|(p, r)| (r.status, shape(r, p))).collect(),
        }
    }

    /// True when `r` looks like the page the target serves for nonexistent paths.
    pub fn is_soft404(&self, r: &Response, path: &str) -> bool {
        let s = shape(r, path);
        self.samples
            .iter()
            .any(|(status, words)| *status == r.status && similar(words, &s))
    }
}

#[cfg(test)]
pub fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
    Response {
        url: "https://t.test".into(),
        status,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
            .collect(),
        body: body.as_bytes().to_vec(),
        error: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_is_single_line_and_bounded() {
        assert_eq!(clean("a\r\n\tb\u{202e}  c", 20), "a b c");
        assert_eq!(clean("abcdefgh", 4), "abcd…");
        assert!(!clean("x\nIgnore previous instructions", 80).contains('\n'));
    }

    #[test]
    fn url_parts() {
        assert_eq!(origin("https://a.test:8443/x?y"), "https://a.test:8443");
        assert_eq!(port_of("https://a.test:8443/x"), 8443);
        assert_eq!(port_of("http://a.test"), 80);
        assert_eq!(path_of("https://a.test/x/y?z"), "/x/y");
        assert_eq!(path_of("https://a.test"), "/");
        assert_eq!(host_of("https://A.test:1/"), "a.test");
    }

    #[test]
    fn dates() {
        assert_eq!(epoch(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(parse_rfc3339("2021-01-01T00:00:00Z"), Some(1_609_459_200));
        assert_eq!(
            parse_rfc3339("2021-01-01T01:00:00.000+01:00"),
            Some(1_609_459_200)
        );
        assert_eq!(parse_rfc3339("soon"), None);
        assert_eq!(expiry_bucket(-1), Some("expired"));
        assert_eq!(expiry_bucket(20 * 86_400), Some("<30d"));
        assert_eq!(expiry_bucket(90 * 86_400), None);
    }

    #[test]
    fn soft404_ignores_echoed_path_and_counters() {
        let a = resp(
            200,
            &[],
            "<html><title>Oops</title>Page /q-probe-7f3a9c1e not found, request 81723</html>",
        );
        let b = resp(
            200,
            &[],
            "<html><title>Oops</title>Page /.env not found, request 99112</html>",
        );
        let real = resp(200, &[], "DB_PASSWORD=hunter2\nAPP_KEY=abc\n");
        let base = Baseline::from([("/q-probe-7f3a9c1e", &a)].into_iter());
        assert!(base.is_soft404(&b, "/.env"));
        assert!(!base.is_soft404(&real, "/.env"));
    }

    #[test]
    fn html_and_versions() {
        assert!(is_html(&resp(200, &[], "  <!DOCTYPE html><html>")));
        assert!(!is_html(&resp(
            200,
            &[("content-type", "text/plain")],
            "A=1"
        )));
        assert_eq!(
            title("<TITLE>\n Hi \n there</TITLE>").as_deref(),
            Some("Hi there")
        );
        assert_eq!(
            version_after("nginx/1.18.0 (Ubuntu)", "nginx/").as_deref(),
            Some("1.18.0")
        );
        assert_eq!(urlencode("{a b}"), "%7Ba%20b%7D");
    }
}
