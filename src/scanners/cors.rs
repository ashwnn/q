//! CORS misconfiguration probes: three benign GETs with attacker-style `Origin` values.
use super::expo_util as u;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::{bail, Result};

pub struct Cors;

const NAME: &str = "cors";

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Arbitrary,
    Null,
    Prefix,
    Insecure,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Arbitrary => "arbitrary",
            Kind::Null => "null",
            Kind::Prefix => "prefix",
            Kind::Insecure => "insecure-scheme",
        }
    }
    fn origin(self, host: &str) -> String {
        match self {
            Kind::Arbitrary => format!("https://{}", u::PROBE_HOST),
            Kind::Null => "null".into(),
            Kind::Prefix => format!("https://{host}.{}", u::PROBE_HOST),
            Kind::Insecure => format!("http://{host}"),
        }
    }
}

/// Did the response grant the origin we sent? Returns (credentials allowed, Vary: Origin present).
fn granted(sent: &str, r: &Response) -> Option<(bool, bool)> {
    if r.status == 0 {
        return None;
    }
    let acao = r.header("access-control-allow-origin")?.trim();
    if !acao.eq_ignore_ascii_case(sent) {
        return None;
    }
    let creds = r
        .header("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let vary = r.header_all("vary").iter().any(|v| {
        v.split(',')
            .any(|p| p.trim().eq_ignore_ascii_case("origin") || p.trim() == "*")
    });
    Some((creds, vary))
}

/// Pure analysis of one path's probe responses.
fn analyze(path: &str, host: &str, https: bool, probes: &[(Kind, Response)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let arbitrary = probes
        .iter()
        .any(|(k, r)| *k == Kind::Arbitrary && granted(&k.origin(host), r).is_some());
    for (kind, r) in probes {
        let Some((creds, vary)) = granted(&kind.origin(host), r) else {
            continue;
        };
        // An origin that reflects anything also reflects the narrower probes: report it once.
        if arbitrary && *kind != Kind::Arbitrary && *kind != Kind::Null {
            continue;
        }
        if *kind == Kind::Insecure && !https {
            continue;
        }
        let (severity, title) = match (kind, creds) {
            (Kind::Arbitrary, true) => {
                (Severity::High, "CORS reflects any origin with credentials")
            }
            (Kind::Arbitrary, false) => (Severity::Low, "CORS reflects any origin"),
            (Kind::Null, true) => (Severity::High, "CORS trusts null origin with credentials"),
            (Kind::Null, false) => (Severity::Low, "CORS trusts null origin"),
            (Kind::Prefix, true) => (
                Severity::High,
                "CORS origin check is a prefix match, with credentials",
            ),
            (Kind::Prefix, false) => (Severity::Medium, "CORS origin check is a prefix match"),
            (Kind::Insecure, true) => (
                Severity::Medium,
                "CORS trusts plain-http origin with credentials",
            ),
            (Kind::Insecure, false) => (Severity::Low, "CORS trusts plain-http origin"),
        };
        let mut f = Finding::new(format!("{}:{path}", kind.label()), severity, title)
            .with("path", path)
            .with("origin_sent", kind.origin(host))
            .with("credentials", creds);
        if !vary {
            f = f.with("vary_origin", false);
        }
        out.push(f);
    }
    out
}

impl Scanner for Cors {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "CORS probes: reflected origin, null origin, prefix-matched origin, credentials"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let origin = u::origin(&target.url);
        let host = target.host().to_string();
        let mut paths = vec![u::path_of(&target.url)];
        for p in ctx.opt_list(NAME, target, "paths").into_iter().take(8) {
            if p.starts_with('/') && !paths.contains(&p) {
                paths.push(p);
            }
        }
        let mut out = Vec::new();
        let (mut sent, mut failed) = (0, 0);
        for path in &paths {
            let mut probes = Vec::new();
            for kind in [Kind::Arbitrary, Kind::Null, Kind::Prefix, Kind::Insecure] {
                if kind == Kind::Insecure && !target.is_https() {
                    continue;
                }
                let req = Request::get(&format!("{origin}{path}"))
                    .header("Origin", &kind.origin(&host))
                    .no_redirects()
                    .max_bytes(4096);
                let r = u::send(ctx, req);
                sent += 1;
                failed += (r.status == 0) as usize;
                probes.push((kind, r));
            }
            out.extend(analyze(path, &host, target.is_https(), &probes));
        }
        if failed > 0 && failed * 2 >= sent {
            bail!("target unreachable for CORS probes");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use u::resp;

    fn run(f: impl Fn(Kind) -> Response) -> Vec<Finding> {
        let probes: Vec<(Kind, Response)> =
            [Kind::Arbitrary, Kind::Null, Kind::Prefix, Kind::Insecure]
                .into_iter()
                .map(|k| (k, f(k)))
                .collect();
        analyze("/", "example.com", true, &probes)
    }

    #[test]
    fn reflecting_server_is_reported_once() {
        let out = run(|k| {
            resp(
                200,
                &[
                    ("access-control-allow-origin", &k.origin("example.com")),
                    ("access-control-allow-credentials", "true"),
                ],
                "",
            )
        });
        let keys: Vec<&str> = out.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["arbitrary:/", "null:/"]);
        assert!(out.iter().all(|f| f.severity == Severity::High));
        assert_eq!(out[0].evidence["vary_origin"], false);
    }

    #[test]
    fn prefix_match_only() {
        let out = run(|k| match k {
            Kind::Prefix => resp(
                200,
                &[
                    (
                        "access-control-allow-origin",
                        "https://example.com.q-probe.invalid",
                    ),
                    ("vary", "Accept, Origin"),
                ],
                "",
            ),
            _ => resp(200, &[], ""),
        });
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].key.as_str(), out[0].severity),
            ("prefix:/", Severity::Medium)
        );
        assert!(!out[0].evidence.contains_key("vary_origin"));
    }

    #[test]
    fn safe_configurations_are_clean() {
        assert!(run(|_| resp(200, &[], "")).is_empty());
        assert!(run(|_| resp(200, &[("access-control-allow-origin", "*")], "")).is_empty());
        assert!(run(|_| resp(
            200,
            &[("access-control-allow-origin", "https://app.example.com")],
            ""
        ))
        .is_empty());
        assert!(run(|_| resp(0, &[], "")).is_empty());
    }
}
