//! Reference scanner: HTTP security headers, version disclosure and cookie flags on the root page.
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Response;
use anyhow::Result;

pub struct Headers;

const REQUIRED: &[(&str, Severity)] = &[
    ("strict-transport-security", Severity::Medium),
    ("content-security-policy", Severity::Medium),
    ("x-content-type-options", Severity::Low),
    ("referrer-policy", Severity::Low),
    ("permissions-policy", Severity::Info),
];
const DISCLOSE: &[&str] = &[
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
];

impl Scanner for Headers {
    fn name(&self) -> &'static str {
        "headers"
    }
    fn description(&self) -> &'static str {
        "missing/weak security headers, server version disclosure, cookie flags"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        Ok(analyze(&ctx.fetch(&target.url)))
    }
}

pub fn analyze(r: &Response) -> Vec<Finding> {
    let mut out = Vec::new();
    if r.status == 0 {
        // Error text varies between runs, so it stays out of evidence.
        out.push(Finding::new(
            "unreachable",
            Severity::High,
            "target unreachable",
        ));
        return out;
    }
    let csp = r.header("content-security-policy").unwrap_or("");
    for (name, sev) in REQUIRED {
        if r.header(name).is_some()
            || (*name == "strict-transport-security" && !r.url.starts_with("https://"))
        {
            continue;
        }
        if *name == "content-security-policy"
            && r.header("content-security-policy-report-only").is_some()
        {
            out.push(Finding::new(
                "csp-report-only",
                Severity::Low,
                "CSP is report-only",
            ));
            continue;
        }
        out.push(Finding::new(
            format!("missing:{name}"),
            *sev,
            format!("missing {name}"),
        ));
    }
    if !csp.contains("frame-ancestors") && r.header("x-frame-options").is_none() {
        out.push(Finding::new(
            "clickjacking",
            Severity::Low,
            "no frame-ancestors or X-Frame-Options",
        ));
    }
    let weak: Vec<&str> = ["'unsafe-inline'", "'unsafe-eval'"]
        .into_iter()
        .filter(|t| csp.contains(t))
        .collect();
    if !weak.is_empty() {
        out.push(
            Finding::new(
                "csp-weak",
                Severity::Low,
                format!("CSP allows {}", weak.join(" and ")),
            )
            .with("tokens", weak),
        );
    }
    for name in DISCLOSE {
        if let Some(v) = r
            .header(name)
            .filter(|v| v.chars().any(|c| c.is_ascii_digit()))
        {
            out.push(
                Finding::new(
                    format!("disclose:{name}"),
                    Severity::Low,
                    format!("{name} discloses version"),
                )
                .with("value", v),
            );
        }
    }
    if r.header("access-control-allow-origin") == Some("*")
        && r.header("access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        out.push(Finding::new(
            "cors-wildcard-creds",
            Severity::High,
            "CORS wildcard with credentials",
        ));
    }
    for c in r.header_all("set-cookie") {
        let mut parts = c.split(';');
        let cname = parts
            .next()
            .unwrap_or("")
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let attrs: Vec<String> = parts
            .map(|a| {
                a.trim()
                    .split('=')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            })
            .collect();
        let miss: Vec<&str> = ["httponly", "samesite", "secure"]
            .into_iter()
            .filter(|a| !attrs.iter().any(|x| x == a))
            .collect();
        if !miss.is_empty() {
            out.push(
                Finding::new(
                    format!("cookie:{cname}"),
                    Severity::Low,
                    format!("cookie {cname} missing {}", miss.join(", ")),
                )
                .with("missing", miss),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &[(&str, &str)]) -> Response {
        Response {
            url: "https://t.test".into(),
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn flags_missing_and_weak() {
        let keys: Vec<String> = analyze(&resp(&[
            (
                "content-security-policy",
                "default-src 'self' 'unsafe-inline'",
            ),
            ("server", "nginx/1.18.0"),
            ("set-cookie", "sid=1; Secure"),
        ]))
        .into_iter()
        .map(|f| f.key)
        .collect();
        for k in [
            "missing:strict-transport-security",
            "clickjacking",
            "csp-weak",
            "disclose:server",
            "cookie:sid",
        ] {
            assert!(keys.iter().any(|x| x == k), "{k} not in {keys:?}");
        }
        assert!(!keys.iter().any(|x| x == "missing:content-security-policy"));
    }

    #[test]
    fn hardened_site_is_clean() {
        let f = analyze(&resp(&[
            ("strict-transport-security", "max-age=63072000"),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "geolocation=()"),
            ("server", "cloudflare"),
        ]));
        assert!(f.is_empty(), "{f:?}");
    }
}
