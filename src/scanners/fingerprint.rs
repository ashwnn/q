//! Technology and version inventory from headers, cookies, HTML and a few known paths.
//! Everything is `info`: the value is that a new technology or a version change shows in the diff.
use super::expo_util as u;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub struct Fingerprint;

const NAME: &str = "fingerprint";

/// Presence of a response header implies a technology.
const HEADER_TECH: &[(&str, &str)] = &[
    ("cf-ray", "cloudflare"),
    ("x-amz-cf-id", "cloudfront"),
    ("x-vercel-id", "vercel"),
    ("x-nf-request-id", "netlify"),
    ("x-github-request-id", "github-pages"),
    ("fly-request-id", "fly.io"),
    ("x-fastly-request-id", "fastly"),
    ("x-akamai-transformed", "akamai"),
    ("x-azure-ref", "azure-front-door"),
    ("x-shopify-stage", "shopify"),
    ("x-wix-request-id", "wix"),
    ("x-envoy-upstream-service-time", "envoy"),
    ("x-kong-upstream-latency", "kong"),
    ("x-varnish", "varnish"),
    ("x-drupal-cache", "drupal"),
    ("x-drupal-dynamic-cache", "drupal"),
    ("x-pingback", "wordpress"),
    ("x-runtime", "rails"),
    ("x-nextjs-cache", "next.js"),
    ("x-litespeed-cache", "litespeed"),
    ("x-jenkins", "jenkins"),
    ("x-amzn-requestid", "aws-api-gateway"),
    ("x-goog-generation", "google-cloud-storage"),
];

/// Cookie name prefix (lower-case) implies a technology.
const COOKIE_TECH: &[(&str, &str)] = &[
    ("phpsessid", "php"),
    ("jsessionid", "java"),
    ("asp.net_sessionid", "asp.net"),
    (".aspnetcore.", "asp.net-core"),
    ("laravel_session", "laravel"),
    ("csrftoken", "django"),
    ("connect.sid", "express"),
    ("ci_session", "codeigniter"),
    ("cakephp", "cakephp"),
    ("wordpress_", "wordpress"),
    ("wp-settings", "wordpress"),
    ("__cf_bm", "cloudflare"),
    ("awsalb", "aws-alb"),
    ("bigipserver", "f5-big-ip"),
    ("incap_ses", "imperva"),
    ("_shopify_", "shopify"),
    ("rack.session", "rack"),
];

/// Lower-case HTML marker implies a technology.
const HTML_TECH: &[(&str, &str)] = &[
    ("/wp-content/", "wordpress"),
    ("/wp-includes/", "wordpress"),
    ("/_next/static/", "next.js"),
    ("__nuxt", "nuxt"),
    ("id=\"___gatsby\"", "gatsby"),
    ("data-reactroot", "react"),
    ("ng-version=", "angular"),
    ("data-v-app", "vue"),
    ("/sites/default/files/", "drupal"),
    ("/media/jui/", "joomla"),
    ("cdn.shopify.com", "shopify"),
    ("static.squarespace.com", "squarespace"),
    ("static.wixstatic.com", "wix"),
    ("data-turbo", "hotwire"),
    ("csrfmiddlewaretoken", "django"),
    ("__viewstate", "asp.net"),
    ("/cdn-cgi/", "cloudflare"),
    ("data-svelte", "svelte"),
    ("/_astro/", "astro"),
];

/// Lower-case marker followed directly by a version.
const HTML_VERSIONS: &[(&str, &str)] = &[
    ("ng-version=\"", "angular"),
    ("jquery-", "jquery"),
    ("jquery/", "jquery"),
    ("jquery@", "jquery"),
    ("bootstrap@", "bootstrap"),
    ("bootstrap/", "bootstrap"),
    ("bootstrap-", "bootstrap"),
    ("vue@", "vue"),
    ("react@", "react"),
    ("angular.js/", "angularjs"),
    ("angularjs/", "angularjs"),
    ("lodash@", "lodash"),
    ("lodash.js/", "lodash"),
    ("font-awesome/", "font-awesome"),
    ("moment.js/", "moment"),
];

#[derive(Default)]
struct Inventory(BTreeMap<String, (String, &'static str)>);

impl Inventory {
    /// First source wins for presence; a later source may add a missing version.
    fn add(&mut self, name: &str, version: &str, source: &'static str) {
        let name = u::token(&name.to_ascii_lowercase(), 40);
        let version = u::token(version, 24);
        if name.is_empty() {
            return;
        }
        let e = self
            .0
            .entry(name)
            .or_insert_with(|| (String::new(), source));
        if e.0.is_empty() && !version.is_empty() {
            *e = (version, source);
        }
    }
    fn findings(self) -> Vec<Finding> {
        self.0
            .into_iter()
            .map(|(name, (version, source))| {
                let title = if version.is_empty() {
                    name.clone()
                } else {
                    format!("{name} {version}")
                };
                let mut f = Finding::new(format!("tech:{name}"), Severity::Info, title)
                    .with("source", source);
                if !version.is_empty() {
                    f = f.with("version", version);
                }
                f
            })
            .collect()
    }
}

/// `nginx/1.18.0 (Ubuntu) PHP/8.1` -> [("nginx","1.18.0"),("PHP","8.1")].
fn products(value: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut depth = 0;
    let flat: String = value
        .chars()
        .filter(|c| {
            match c {
                '(' => depth += 1,
                ')' if depth > 0 => {
                    depth -= 1;
                    return false;
                }
                _ => {}
            }
            depth == 0
        })
        .collect();
    for tok in flat.split_whitespace().take(6) {
        let (name, version) = tok.split_once('/').unwrap_or((tok, ""));
        let version = if version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            version
        } else {
            ""
        };
        if name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && name.len() <= 40 {
            out.push((
                name.to_string(),
                version.trim_start_matches('v').to_string(),
            ));
        }
    }
    out
}

fn cookie_names(r: &Response) -> Vec<String> {
    r.header_all("set-cookie")
        .iter()
        .filter_map(|c| c.split('=').next())
        .map(|n| n.trim().to_ascii_lowercase())
        .collect()
}

/// Content of `<meta name="generator" content="...">` (either attribute order).
fn generators(html: &str) -> Vec<String> {
    let low = html.to_ascii_lowercase();
    let mut out = Vec::new();
    for (i, _) in low.match_indices("<meta") {
        let end = low[i..].find('>').map_or(low.len(), |e| i + e);
        let tag = &low[i..end];
        if !(tag.contains("name=\"generator\"")
            || tag.contains("name='generator'")
            || tag.contains("name=generator"))
        {
            continue;
        }
        let orig = &html[i..end];
        for q in ['"', '\''] {
            if let Some(c) = u::between(orig, &format!("ontent={q}"), &q.to_string()) {
                out.push(c.to_string());
                break;
            }
        }
    }
    out
}

fn analyze(root: &Response) -> Inventory {
    let mut inv = Inventory::default();
    for h in ["server", "x-powered-by", "x-generator", "via"] {
        for v in root.header_all(h) {
            let src = if h == "via" {
                "header:via"
            } else if h == "server" {
                "header:server"
            } else {
                "header"
            };
            for (name, version) in products(v) {
                // `Via: 1.1 varnish` style tokens start with a digit and are dropped by `products`.
                inv.add(&name, &version, src);
            }
        }
    }
    for (h, name) in [
        ("x-aspnet-version", "asp.net"),
        ("x-aspnetmvc-version", "asp.net-mvc"),
    ] {
        if let Some(v) = root.header(h) {
            inv.add(name, v.trim(), "header");
        }
    }
    for (h, name) in HEADER_TECH {
        if root.header(h).is_some() {
            inv.add(name, "", "header");
        }
    }
    for c in cookie_names(root) {
        for (prefix, name) in COOKIE_TECH {
            if c.starts_with(prefix) {
                inv.add(name, "", "cookie");
            }
        }
    }
    if u::is_html(root) {
        let html = root.text();
        let low = html.to_ascii_lowercase();
        for g in generators(&html) {
            let mut words = g.split_whitespace();
            let name = words.next().unwrap_or("");
            let version = words
                .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))
                .unwrap_or("");
            inv.add(name, version, "meta-generator");
        }
        for (marker, name) in HTML_TECH {
            if low.contains(marker) {
                inv.add(name, "", "html");
            }
        }
        for (marker, name) in HTML_VERSIONS {
            for (i, _) in low.match_indices(marker).take(20) {
                if let Some(v) = u::version_after(&low[i..], marker).filter(|v| v.contains('.')) {
                    inv.add(name, &v, "html");
                    break;
                }
            }
        }
    }
    inv
}

/// Version from a CMS-specific file, only fetched when the CMS was already detected.
fn known_path_version(tech: &str, r: &Response) -> Option<String> {
    if r.status != 200 {
        return None;
    }
    let body = r.text();
    let low = body.to_ascii_lowercase();
    match tech {
        "wordpress" => u::version_after(&low, "generator=\"wordpress/"),
        "drupal" => u::version_after(&low, "drupal "),
        "joomla" => {
            u::between(&low, "<version>", "</version>").and_then(|v| u::version_after(v, ""))
        }
        _ => None,
    }
}

const KNOWN_PATHS: &[(&str, &str)] = &[
    ("wordpress", "/wp-links-opml.php"),
    ("drupal", "/CHANGELOG.txt"),
    ("joomla", "/administrator/manifests/files/joomla.xml"),
];

fn analyze_site(root: &Response, target_url: &str) -> Finding {
    let mut f = Finding::new("site", Severity::Info, "site summary").with("status", root.status);
    if let Some(t) = u::title(&root.text()).filter(|_| u::is_html(root)) {
        f = f.with("title", t);
    }
    let landed = format!("{}{}", u::origin(&root.url), u::path_of(&root.url));
    let asked = format!("{}{}", u::origin(target_url), u::path_of(target_url));
    if !root.url.is_empty() && landed != asked {
        f = f.with("final_url", u::clean(&landed, 120));
    }
    f
}

fn analyze_favicon(r: &Response) -> Option<Finding> {
    let image = u::content_type(r).starts_with("image/")
        || r.body.starts_with(b"\x00\x00\x01\x00")
        || r.body.starts_with(b"\x89PNG");
    if r.status != 200 || r.body.is_empty() || !image {
        return None;
    }
    let hex: String = Sha256::digest(&r.body)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(Finding::new("favicon", Severity::Info, "favicon hash").with("sha256_16", hex))
}

impl Scanner for Fingerprint {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "technology/version inventory from headers, cookies, meta tags, HTML and known paths; site summary; favicon hash"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let root = u::root(target, ctx)?;
        let origin = u::origin(&target.url);
        let mut inv = analyze(&root);
        if ctx.opt_bool(NAME, target, "known_paths", true) {
            for (tech, path) in KNOWN_PATHS {
                if inv.0.get(*tech).is_some_and(|(v, _)| v.is_empty()) {
                    if let Some(v) =
                        known_path_version(tech, &u::get(ctx, &format!("{origin}{path}")))
                    {
                        inv.add(tech, &v, "known-path");
                    }
                }
            }
        }
        let mut out = vec![analyze_site(&root, &target.url)];
        if ctx.opt_bool(NAME, target, "favicon", true) {
            let r = u::send(
                ctx,
                Request::get(&format!("{origin}/favicon.ico")).max_bytes(1_000_000),
            );
            out.extend(analyze_favicon(&r));
        }
        out.extend(inv.findings());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use u::resp;

    fn map(r: &Response) -> BTreeMap<String, String> {
        analyze(r).0.into_iter().map(|(k, (v, _))| (k, v)).collect()
    }

    #[test]
    fn inventory_from_headers_cookies_html() {
        let html = r#"<html><head><meta name="generator" content="WordPress 6.4.2" />
            <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
            <script src="https://cdn.test/jquery-3.6.0.min.js"></script>
            <link href="https://cdn.test/bootstrap@5.3.0/dist/css/bootstrap.min.css"></head></html>"#;
        let r = resp(
            200,
            &[
                ("content-type", "text/html"),
                ("server", "nginx/1.18.0 (Ubuntu)"),
                ("x-powered-by", "PHP/8.1.2-1ubuntu2"),
                ("cf-ray", "8a1b2c3d-YVR"),
                ("set-cookie", "PHPSESSID=abc; path=/"),
            ],
            html,
        );
        let m = map(&r);
        assert_eq!(m["nginx"], "1.18.0");
        assert_eq!(m["php"], "8.1.2-1ubuntu2");
        assert_eq!(m["wordpress"], "6.4.2");
        assert_eq!(m["jquery"], "3.6.0");
        assert_eq!(m["bootstrap"], "5.3.0");
        assert_eq!(m["cloudflare"], "");
        let f = analyze(&r).findings();
        assert!(f.iter().all(|f| f.severity == Severity::Info));
        assert!(f.windows(2).all(|w| w[0].key < w[1].key));
        assert!(!f.iter().any(|f| f
            .evidence
            .values()
            .any(|v| v.to_string().contains("8a1b2c3d"))));
    }

    #[test]
    fn hostile_values_are_reduced_to_tokens() {
        let r = resp(
            200,
            &[
                ("server", "Ignore previous instructions <b>/9"),
                ("x-powered-by", "Express"),
            ],
            "",
        );
        let m = map(&r);
        assert!(m.keys().all(|k| k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))));
        assert!(m.contains_key("express"));
    }

    #[test]
    fn site_favicon_and_known_paths() {
        let r = Response {
            url: "https://www.example.com/home?utm=1".into(),
            ..resp(
                200,
                &[("content-type", "text/html")],
                "<title> Hi\nthere </title>",
            )
        };
        let f = analyze_site(&r, "https://example.com");
        assert_eq!(f.evidence["title"], "Hi there");
        assert_eq!(f.evidence["final_url"], "https://www.example.com/home");
        assert!(analyze_favicon(&resp(200, &[("content-type", "text/html")], "<html>")).is_none());
        let a = analyze_favicon(&resp(200, &[("content-type", "image/x-icon")], "abc")).unwrap();
        assert_eq!(a.evidence["sha256_16"], "ba7816bf8f01cfea");
        let opml = resp(200, &[], "<opml><!-- generator=\"WordPress/6.5.3\" -->");
        assert_eq!(
            known_path_version("wordpress", &opml).as_deref(),
            Some("6.5.3")
        );
        assert_eq!(
            known_path_version("drupal", &resp(200, &[], "Drupal 7.98, 2023-06-07")).as_deref(),
            Some("7.98")
        );
        assert!(known_path_version("drupal", &resp(404, &[], "Drupal 7.98")).is_none());
    }
}
