//! Safe HTTP behaviour checks: allowed methods, TRACE, Host / X-Forwarded-Host reflection,
//! cacheable cookies and error pages that leak stack traces.
use super::expo_util as u;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::Result;
use std::collections::BTreeSet;

pub struct HttpConf;

const NAME: &str = "httpconf";
const RISKY: &[&str] = &["CONNECT", "DELETE", "PATCH", "PUT", "TRACE", "TRACK"];
const WEBDAV: &[&str] = &[
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "UNLOCK",
];

/// (id, needle in lower-cased body, title). Order is the report order.
const LEAKS: &[(&str, &str, &str)] = &[
    (
        "python-traceback",
        "traceback (most recent call last)",
        "Python traceback in error page",
    ),
    (
        "django-debug",
        "you're seeing this error because you have <code>debug = true</code>",
        "Django DEBUG page",
    ),
    (
        "werkzeug-debugger",
        "werkzeug debugger",
        "Werkzeug debugger page",
    ),
    (
        "java-stacktrace",
        "\tat java.",
        "Java stack trace in error page",
    ),
    (
        "java-stacktrace",
        "\tat org.",
        "Java stack trace in error page",
    ),
    (
        "java-stacktrace",
        "java.lang.",
        "Java stack trace in error page",
    ),
    (
        "spring-whitelabel",
        "whitelabel error page",
        "Spring Boot default error page",
    ),
    (
        "tomcat-error",
        "apache tomcat/",
        "Tomcat default error page with version",
    ),
    (
        "aspnet-yellow-page",
        "server error in '/' application",
        "ASP.NET detailed error page",
    ),
    (
        "aspnet-stacktrace",
        "system.web.",
        "ASP.NET stack trace in error page",
    ),
    (
        "php-error",
        "<b>fatal error</b>:",
        "PHP error message in page",
    ),
    ("php-error", "<b>warning</b>:", "PHP error message in page"),
    ("php-error", "<b>notice</b>:", "PHP error message in page"),
    (
        "php-error",
        "<b>parse error</b>:",
        "PHP error message in page",
    ),
    ("laravel-debug", "ignition-", "Laravel debug error page"),
    (
        "laravel-debug",
        "whoops, looks like something went wrong",
        "Laravel debug error page",
    ),
    (
        "symfony-debug",
        "symfony exception",
        "Symfony debug error page",
    ),
    ("rails-debug", "rails.root:", "Rails development error page"),
    (
        "rails-debug",
        "actioncontroller::routingerror",
        "Rails development error page",
    ),
    (
        "node-stacktrace",
        "node_modules/",
        "Node.js stack trace in error page",
    ),
    (
        "node-stacktrace",
        "at module._compile",
        "Node.js stack trace in error page",
    ),
    (
        "go-panic",
        "goroutine 1 [running]",
        "Go panic trace in error page",
    ),
    (
        "sql-error",
        "you have an error in your sql syntax",
        "SQL error message in page",
    ),
    ("sql-error", "sqlstate[", "SQL error message in page"),
    ("sql-error", "pg::syntaxerror", "SQL error message in page"),
    ("sql-error", "ora-00", "SQL error message in page"),
    (
        "express-default",
        "<pre>cannot get /",
        "Express default error page",
    ),
];

fn methods_of(r: &Response) -> BTreeSet<String> {
    ["allow", "access-control-allow-methods", "public"]
        .iter()
        .flat_map(|h| r.header_all(h))
        .flat_map(|v| v.split(','))
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| {
            !m.is_empty() && m.len() <= 16 && m.chars().all(|c| c.is_ascii_uppercase() || c == '-')
        })
        .collect()
}

fn analyze_options(r: &Response) -> Vec<Finding> {
    let mut out = Vec::new();
    if r.status == 0 {
        return out;
    }
    let all = methods_of(r);
    let pick = |set: &[&str]| -> Vec<String> {
        all.iter()
            .filter(|m| set.contains(&m.as_str()))
            .cloned()
            .collect()
    };
    let risky = pick(RISKY);
    if !risky.is_empty() {
        out.push(
            Finding::new(
                "methods",
                Severity::Low,
                format!("server advertises {}", risky.join(", ")),
            )
            .with("methods", risky),
        );
    }
    let dav = pick(WEBDAV);
    if r.header("dav").is_some() || !dav.is_empty() {
        out.push(Finding::new("webdav", Severity::Medium, "WebDAV enabled").with("methods", dav));
    }
    out
}

fn analyze_trace(r: &Response) -> Vec<Finding> {
    let echoed = r
        .text()
        .to_ascii_lowercase()
        .contains(&format!("x-q-probe: {}", u::CANARY));
    if r.status == 200 && (echoed || u::content_type(r).starts_with("message/http")) {
        return vec![
            Finding::new("trace", Severity::Medium, "TRACE method enabled")
                .with("echoes_headers", echoed),
        ];
    }
    Vec::new()
}

/// Where a probe value sent in `header` came back.
fn analyze_reflect(header: &str, r: &Response) -> Vec<Finding> {
    let hay = |s: &str| s.to_ascii_lowercase().contains(u::PROBE_HOST);
    let mut places = Vec::new();
    if r.header("location").is_some_and(hay) {
        places.push("location");
    }
    if hay(&r.text()) {
        places.push("body");
    }
    if places.is_empty() {
        return Vec::new();
    }
    let cacheable = r.header("cache-control").is_some_and(|c| {
        let c = c.to_ascii_lowercase();
        (c.contains("public") || c.contains("max-age") || c.contains("s-maxage"))
            && !c.contains("no-store")
            && !c.contains("private")
            && !c.contains("max-age=0")
    });
    let (key, title, mut severity) = if header == "host" {
        (
            "host-reflected",
            "arbitrary Host header reflected in response",
            Severity::Medium,
        )
    } else {
        (
            "forwarded-host-reflected",
            "X-Forwarded-Host reflected in response",
            Severity::Medium,
        )
    };
    if cacheable && header != "host" {
        severity = Severity::High;
    }
    vec![Finding::new(key, severity, title)
        .with("in", places)
        .with("cacheable", cacheable)]
}

fn analyze_cache(root: &Response) -> Vec<Finding> {
    let cc = root
        .header_all("cache-control")
        .join(",")
        .to_ascii_lowercase();
    let shared = (cc.contains("public") || cc.contains("s-maxage"))
        && !cc.contains("no-store")
        && !cc.contains("private");
    if shared && root.header("set-cookie").is_some() {
        return vec![Finding::new(
            "cacheable-set-cookie",
            Severity::Medium,
            "response sets a cookie but is publicly cacheable",
        )
        .with("cache_control", u::clean(&cc, 80))];
    }
    Vec::new()
}

/// Stack traces and framework debug pages in `(where, response)` pairs.
fn analyze_errors(pages: &[(&str, &Response)]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for (place, r) in pages {
        if r.status == 0 {
            continue;
        }
        let body = r.text().to_ascii_lowercase();
        for (id, needle, title) in LEAKS {
            let key = format!("error-leak:{id}");
            if body.contains(needle) && !out.iter().any(|f| f.key == key) {
                let severity = if id.ends_with("-default")
                    || *id == "spring-whitelabel"
                    || *id == "tomcat-error"
                {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                out.push(Finding::new(key, severity, *title).with("seen_on", *place));
            }
        }
    }
    out
}

impl Scanner for HttpConf {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "allowed methods, TRACE, Host/X-Forwarded-Host reflection, cacheable cookies, stack traces in error pages"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let root = u::root(target, ctx)?;
        let origin = u::origin(&target.url);
        let url = target.url.as_str();
        let small = |r: Request| u::send(ctx, r.no_redirects().max_bytes(65_536));
        let mut out = analyze_cache(&root);

        if ctx.opt_bool(NAME, target, "methods", true) {
            out.extend(analyze_options(&small(Request::get(url).method("OPTIONS"))));
            let trace = small(
                Request::get(url)
                    .method("TRACE")
                    .header("X-Q-Probe", u::CANARY),
            );
            out.extend(analyze_trace(&trace));
        }
        if ctx.opt_bool(NAME, target, "host_header", true) {
            // The constant cache-buster keeps any cached copy of the probe away from real URLs.
            let probe = format!("{origin}/?{}=1", u::CANARY);
            out.extend(analyze_reflect(
                "host",
                &small(Request::get(&probe).header("Host", u::PROBE_HOST)),
            ));
            let fwd = small(Request::get(&probe).header("X-Forwarded-Host", u::PROBE_HOST));
            out.extend(analyze_reflect("x-forwarded-host", &fwd));
        }
        if ctx.opt_bool(NAME, target, "error_pages", true) {
            let missing = u::get(ctx, &format!("{origin}/{}", u::CANARY));
            let encoded = u::get(ctx, &format!("{origin}/{}/%25%7B%7D", u::CANARY));
            let pages = [
                ("root", root.as_ref()),
                ("not-found", &missing),
                ("odd-path", &encoded),
            ];
            out.extend(analyze_errors(&pages));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use u::resp;

    #[test]
    fn options_and_trace() {
        let r = resp(
            200,
            &[("allow", "GET, HEAD, put, DELETE, PROPFIND, <script>")],
            "",
        );
        let out = analyze_options(&r);
        assert_eq!(
            out[0].evidence["methods"],
            serde_json::json!(["DELETE", "PUT"])
        );
        assert_eq!(out[1].key, "webdav");
        assert!(analyze_options(&resp(200, &[("allow", "GET, HEAD, OPTIONS")], "")).is_empty());

        let echo = resp(
            200,
            &[("content-type", "message/http")],
            "TRACE / HTTP/1.1\r\nX-Q-Probe: q-probe-7f3a9c1e\r\n",
        );
        assert_eq!(analyze_trace(&echo)[0].key, "trace");
        assert!(analyze_trace(&resp(405, &[], "")).is_empty());
        assert!(analyze_trace(&resp(
            200,
            &[("content-type", "text/html")],
            "<html>home</html>"
        ))
        .is_empty());
    }

    #[test]
    fn reflection() {
        let r = resp(
            301,
            &[
                ("location", "https://q-probe.invalid/"),
                ("cache-control", "public, max-age=600"),
            ],
            "",
        );
        let f = &analyze_reflect("x-forwarded-host", &r)[0];
        assert_eq!(
            (f.key.as_str(), f.severity),
            ("forwarded-host-reflected", Severity::High)
        );
        let r = resp(200, &[], "<link href=\"http://q-probe.invalid/a.css\">");
        let f = &analyze_reflect("host", &r)[0];
        assert_eq!(f.evidence["in"], serde_json::json!(["body"]));
        assert!(analyze_reflect("host", &resp(400, &[], "Bad Request")).is_empty());
    }

    #[test]
    fn cache_and_errors() {
        let r = resp(
            200,
            &[
                ("cache-control", "public, max-age=60"),
                ("set-cookie", "sid=1"),
            ],
            "",
        );
        assert_eq!(analyze_cache(&r)[0].key, "cacheable-set-cookie");
        assert!(analyze_cache(&resp(
            200,
            &[("cache-control", "private"), ("set-cookie", "sid=1")],
            ""
        ))
        .is_empty());

        let e = resp(
            500,
            &[],
            "<pre>Traceback (most recent call last):\n File x</pre> SQLSTATE[42000] sqlstate[",
        );
        let ok = resp(404, &[], "<h1>Not Found</h1>");
        let out = analyze_errors(&[("root", &ok), ("not-found", &e), ("odd-path", &e)]);
        let keys: Vec<&str> = out.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            ["error-leak:python-traceback", "error-leak:sql-error"]
        );
        assert_eq!(out[0].evidence["seen_on"], "not-found");
    }
}
