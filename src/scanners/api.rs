//! API surface discovery: published OpenAPI/Swagger documents, well-known metadata endpoints and
//! GraphQL. The endpoint inventory is stored as grouped lists so a new or removed endpoint shows
//! up as a one-line change. GET only: GraphQL is queried through its GET transport.
use super::osint::{capped, clean, first_party, host_of, probe};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub struct Api;

const SPEC_PATHS: &[&str] = &[
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger.yaml",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/api/docs/openapi.json",
    "/swagger/v1/swagger.json",
    "/docs/openapi.json",
    "/.well-known/openapi.json",
];
const WELL_KNOWN: &[&str] = &[
    "openid-configuration",
    "oauth-authorization-server",
    "oauth-protected-resource",
    "jwks.json",
    "apple-app-site-association",
    "assetlinks.json",
    "ai-plugin.json",
    "host-meta.json",
    "nodeinfo",
];
const GRAPHQL_PATHS: &[&str] = &[
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/v1",
    "/query",
    "/gql",
];
const METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];
const PER_FINDING: usize = 12;
const MAX_GROUPS: usize = 40;

#[derive(Debug, Default, PartialEq)]
pub struct Spec {
    pub title: String,
    /// "GET /users/{id}"
    pub ops: BTreeSet<String>,
    pub auth: BTreeSet<String>,
}

fn safe_path(p: &str) -> Option<String> {
    (p.starts_with('/')
        && p.len() <= 120
        && !p.chars().any(|c| c.is_control() || c.is_whitespace()))
    .then(|| p.to_string())
}

/// Parse an OpenAPI 3 / Swagger 2 document, JSON or YAML. `None` when it is not a spec.
pub fn parse_spec(body: &str) -> Option<Spec> {
    let mut spec = Spec::default();
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if !(v["openapi"].is_string() || v["swagger"].is_string()) {
            return None;
        }
        spec.title = clean(v["info"]["title"].as_str().unwrap_or(""), 60);
        for (path, item) in v["paths"].as_object()? {
            let Some(path) = safe_path(path) else {
                continue;
            };
            for m in METHODS {
                if item.get(m).is_some() {
                    spec.ops
                        .insert(format!("{} {path}", m.to_ascii_uppercase()));
                }
            }
        }
        for schemes in [
            &v["components"]["securitySchemes"],
            &v["securityDefinitions"],
        ] {
            for (name, s) in schemes.as_object().into_iter().flatten() {
                let kind = s["scheme"].as_str().or(s["type"].as_str()).unwrap_or("");
                spec.auth.insert(clean(&format!("{name}:{kind}"), 40));
            }
        }
        return Some(spec);
    }
    // YAML: only the `paths:` block is needed, and it is plain two-level indentation.
    if !body
        .lines()
        .any(|l| l.starts_with("openapi:") || l.starts_with("swagger:"))
    {
        return None;
    }
    let (mut in_paths, mut current, mut path_indent) = (false, None::<String>, 0);
    for line in body.lines() {
        let text = line.trim_end();
        let indent = text.len() - text.trim_start().len();
        let item = text.trim().trim_end_matches(':').trim_matches(['"', '\'']);
        if text.is_empty() || text.trim_start().starts_with('#') {
            continue;
        }
        if indent == 0 {
            in_paths = text.starts_with("paths:");
            if let Some(t) = text.strip_prefix("title:") {
                spec.title = clean(t.trim().trim_matches(['"', '\'']), 60);
            }
            continue;
        }
        if !in_paths {
            if spec.title.is_empty() {
                if let Some(t) = text.trim().strip_prefix("title:") {
                    spec.title = clean(t.trim().trim_matches(['"', '\'']), 60);
                }
            }
            continue;
        }
        if item.starts_with('/')
            && text.ends_with(':')
            && (current.is_none() || indent <= path_indent)
        {
            current = safe_path(item);
            path_indent = indent;
        } else if let Some(p) = current
            .as_ref()
            .filter(|_| indent > path_indent && text.ends_with(':'))
        {
            if METHODS.contains(&item) {
                spec.ops
                    .insert(format!("{} {p}", item.to_ascii_uppercase()));
            }
        }
    }
    Some(spec)
}

/// Split a sorted inventory into findings of bounded size, grouped by a stable prefix so adding
/// one item changes exactly one finding.
fn grouped(
    items: &BTreeSet<String>,
    group_of: impl Fn(&str) -> String,
) -> BTreeMap<String, Vec<String>> {
    let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for i in items {
        g.entry(group_of(i)).or_default().push(i.clone());
    }
    g
}

fn first_segment(op: &str) -> String {
    let path = op.split(' ').nth(1).unwrap_or("/");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // Skip prefixes every route shares (`/api`, `/v1`) so groups stay small.
    let skip = segs
        .iter()
        .take_while(|s| {
            **s == "api"
                || (s.starts_with('v')
                    && s.len() <= 3
                    && s[1..].chars().all(|c| c.is_ascii_digit()))
        })
        .count();
    format!("/{}", segs[..(skip + 1).min(segs.len())].join("/"))
}

pub fn spec_findings(spec_path: &str, spec: &Spec) -> Vec<Finding> {
    let mut out = vec![Finding::new(
        format!("spec:{spec_path}"),
        Severity::Low,
        format!("API specification is public at {spec_path}"),
    )
    .with("title", spec.title.clone())
    .with(
        "auth_schemes",
        capped(spec.auth.iter().cloned().collect(), 8),
    )];
    let groups = grouped(&spec.ops, first_segment);
    for (g, ops) in groups.iter().take(MAX_GROUPS) {
        out.push(
            Finding::new(
                format!("endpoints:{spec_path}:{g}"),
                Severity::Info,
                format!("API endpoints under {g}"),
            )
            .with("ops", capped(ops.clone(), PER_FINDING)),
        );
    }
    if groups.len() > MAX_GROUPS {
        out.push(
            Finding::new(
                format!("endpoints-overflow:{spec_path}"),
                Severity::Info,
                "more endpoint groups than reported",
            )
            .with("groups", groups.len()),
        );
    }
    out
}

/// A `/.well-known/<name>` document. Only valid JSON counts, so catch-all 200 pages are ignored.
pub fn well_known_finding(name: &str, body: &str) -> Option<Finding> {
    let v: Value = serde_json::from_str(body).ok()?;
    if !(v.is_object() || v.is_array()) {
        return None;
    }
    let strs = |x: &Value| -> Vec<String> {
        x.as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(|s| clean(s, 40)))
            .collect()
    };
    let mut f = Finding::new(
        format!("well-known:{name}"),
        Severity::Info,
        format!("/.well-known/{name} is published"),
    );
    match name {
        "openid-configuration" | "oauth-authorization-server" => {
            let grants = strs(&v["grant_types_supported"]);
            if grants.iter().any(|g| g == "password" || g == "implicit") {
                f.severity = Severity::Low;
                f.title = format!("/.well-known/{name} advertises legacy OAuth grants");
            }
            f = f
                .with("issuer", clean(v["issuer"].as_str().unwrap_or(""), 80))
                .with("grants", capped(grants, 8));
        }
        "jwks.json" => {
            let algs = v["keys"].as_array().into_iter().flatten();
            let algs = algs.filter_map(|k| {
                k["alg"]
                    .as_str()
                    .or(k["kty"].as_str())
                    .map(|s| clean(s, 12))
            });
            f = f.with("algs", capped(algs.collect(), 6));
        }
        "apple-app-site-association" => {
            let d = v["applinks"]["details"].as_array().into_iter().flatten();
            let ids = d.flat_map(|x| {
                strs(&x["appIDs"])
                    .into_iter()
                    .chain(x["appID"].as_str().map(|s| clean(s, 40)))
            });
            f = f.with("apps", capped(ids.collect(), 6));
        }
        "assetlinks.json" => {
            let p = v.as_array().into_iter().flatten();
            let p = p.filter_map(|x| x["target"]["package_name"].as_str().map(|s| clean(s, 40)));
            f = f.with("apps", capped(p.collect(), 6));
        }
        "ai-plugin.json" => f = f.with("api", clean(v["api"]["url"].as_str().unwrap_or(""), 80)),
        _ => {}
    }
    Some(f)
}

/// Does a response body look like a GraphQL server answering (data or GraphQL-shaped errors)?
pub fn is_graphql(body: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    v["data"]["__typename"].is_string()
        || v["errors"]
            .as_array()
            .is_some_and(|e| !e.is_empty() && e.iter().all(|x| x["message"].is_string()))
}

/// Findings for one GraphQL endpoint; `introspection` is the body of the schema query, if any.
pub fn graphql_findings(path: &str, introspection: Option<&str>) -> Vec<Finding> {
    let schema = introspection
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
        .map(|v| v["data"]["__schema"].clone())
        .filter(|s| s.is_object());
    let Some(schema) = schema else {
        return vec![Finding::new(
            format!("graphql:{path}"),
            Severity::Info,
            format!("GraphQL endpoint at {path} (introspection not available over GET)"),
        )];
    };
    let mut out = vec![Finding::new(
        format!("graphql-introspection:{path}"),
        Severity::Medium,
        format!("GraphQL introspection enabled at {path}"),
    )];
    for (kind, root) in [("queries", "queryType"), ("mutations", "mutationType")] {
        let names: BTreeSet<String> = schema[root]["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f["name"].as_str())
            .filter(|n| n.len() <= 60 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .map(str::to_string)
            .collect();
        let groups = grouped(&names, |n| {
            n.chars().take(1).collect::<String>().to_ascii_lowercase()
        });
        for (g, items) in groups {
            out.push(
                Finding::new(
                    format!("graphql-{kind}:{path}:{g}"),
                    Severity::Info,
                    format!("GraphQL {kind} at {path} starting with {g}"),
                )
                .with("fields", capped(items, PER_FINDING)),
            );
        }
    }
    out
}

impl Scanner for Api {
    fn name(&self) -> &'static str {
        "api"
    }
    fn description(&self) -> &'static str {
        "API surface: public OpenAPI/Swagger specs with endpoint inventory, well-known endpoints, GraphQL"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let n = self.name();
        if ctx.fetch(&target.url).status == 0 {
            bail!("target unreachable");
        }
        let host = target.host().to_ascii_lowercase();
        // Same-site answers only: a redirect to a third party says nothing about this target.
        let get = |path: &str, req: fn(Request) -> Request| -> Result<Option<Response>> {
            let r = probe(
                ctx,
                req(Request::get(&format!("{}{path}", target.url)).max_bytes(2_000_000)),
            )?;
            let same = host_of(&r.url).is_some_and(|h| first_party(&h, &host));
            Ok((r.status == 200 && same).then_some(r))
        };
        let plain = |r: Request| r;
        let mut out = Vec::new();

        let mut spec_paths: Vec<String> = SPEC_PATHS.iter().map(|s| s.to_string()).collect();
        spec_paths.extend(ctx.opt_list(n, target, "spec_paths").into_iter().take(20));
        let mut seen = Vec::new();
        for p in &spec_paths {
            let Some(spec) = get(p, plain)?.and_then(|r| parse_spec(&r.text())) else {
                continue;
            };
            if seen.contains(&spec) {
                continue; // the same document served under several paths
            }
            out.extend(spec_findings(p, &spec));
            seen.push(spec);
        }
        if ctx.opt_bool(n, target, "well_known", true) {
            for name in WELL_KNOWN {
                if let Some(r) = get(&format!("/.well-known/{name}"), plain)? {
                    out.extend(well_known_finding(name, &r.text()));
                }
            }
        }
        if ctx.opt_bool(n, target, "graphql", true) {
            let mut paths: Vec<String> = GRAPHQL_PATHS.iter().map(|s| s.to_string()).collect();
            paths.extend(
                ctx.opt_list(n, target, "graphql_paths")
                    .into_iter()
                    .take(10),
            );
            // The content type and preflight header satisfy CSRF protection on GET in common servers.
            let gql = |r: Request| {
                r.header("Content-Type", "application/json")
                    .header("Apollo-Require-Preflight", "true")
            };
            let mut schemas = Vec::new();
            for p in &paths {
                let Some(r) = get(&format!("{p}?query=%7B__typename%7D"), gql)? else {
                    continue;
                };
                if !is_graphql(&r.text()) {
                    continue;
                }
                let q = "%7B__schema%7BqueryType%7Bfields%7Bname%7D%7DmutationType%7Bfields%7Bname%7D%7D%7D%7D";
                let schema = get(&format!("{p}?query={q}"), gql)?.map(|r| r.text());
                if schema.is_some() && schemas.contains(&schema) {
                    continue; // one server mounted on several paths
                }
                schemas.push(schema.clone());
                out.extend(graphql_findings(p, schema.as_deref()));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON_SPEC: &str = r#"{"openapi":"3.0.1","info":{"title":"Shop\nAPI","version":"1.4.2"},
      "paths":{"/api/v1/users":{"get":{},"post":{}},"/api/v1/users/{id}":{"delete":{},"parameters":[]},
               "/api/v1/orders":{"get":{}},"/health":{"get":{}},"bad path\n":{"get":{}}},
      "components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}}}"#;

    fn keys(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.key.as_str()).collect()
    }

    #[test]
    fn json_spec_becomes_grouped_inventory() {
        let spec = parse_spec(JSON_SPEC).unwrap();
        assert_eq!(spec.title, "Shop API");
        assert_eq!(spec.ops.len(), 5);
        let f = spec_findings("/openapi.json", &spec);
        assert_eq!(
            keys(&f),
            [
                "spec:/openapi.json",
                "endpoints:/openapi.json:/api/v1/orders",
                "endpoints:/openapi.json:/api/v1/users",
                "endpoints:/openapi.json:/health"
            ]
        );
        assert_eq!(
            f[2].evidence["ops"],
            serde_json::json!([
                "DELETE /api/v1/users/{id}",
                "GET /api/v1/users",
                "POST /api/v1/users"
            ])
        );
        assert_eq!(
            f[0].evidence["auth_schemes"],
            serde_json::json!(["bearerAuth:bearer"])
        );
        assert!(parse_spec(r#"{"hello":"world"}"#).is_none());
        assert!(parse_spec("<html>not found</html>").is_none());
    }

    #[test]
    fn new_endpoint_changes_exactly_one_finding() {
        let a = spec_findings("/s", &parse_spec(JSON_SPEC).unwrap());
        let more = JSON_SPEC.replace(
            r#""/health""#,
            r#""/api/v1/orders/{id}/refund":{"post":{}},"/health""#,
        );
        let b = spec_findings("/s", &parse_spec(&more).unwrap());
        assert_eq!(keys(&a), keys(&b));
        let diff: Vec<&str> = a
            .iter()
            .zip(&b)
            .filter(|(x, y)| x != y)
            .map(|(x, _)| x.key.as_str())
            .collect();
        assert_eq!(diff, ["endpoints:/s:/api/v1/orders"]);
    }

    #[test]
    fn yaml_spec_paths() {
        let y = "openapi: 3.0.0\ninfo:\n  title: 'Pets'\npaths:\n  /pets:\n    get:\n      summary: x\n      responses:\n        '200':\n          description: ok\n    post:\n      summary: y\n  \"/pets/{id}\":\n    parameters:\n      - name: id\n    delete:\n      summary: z\ncomponents:\n  schemas:\n    /not-a-path:\n      get:\n";
        let s = parse_spec(y).unwrap();
        let ops: Vec<&str> = s.ops.iter().map(String::as_str).collect();
        assert_eq!(ops, ["DELETE /pets/{id}", "GET /pets", "POST /pets"]);
        assert_eq!(s.title, "Pets");
    }

    #[test]
    fn well_known_documents() {
        let f = well_known_finding(
            "openid-configuration",
            r#"{"issuer":"https://id.shop.test","grant_types_supported":["password","authorization_code"]}"#,
        )
        .unwrap();
        assert_eq!(
            (f.key.as_str(), f.severity),
            ("well-known:openid-configuration", Severity::Low)
        );
        assert_eq!(
            f.evidence["grants"],
            serde_json::json!(["authorization_code", "password"])
        );
        assert!(well_known_finding("jwks.json", "<html>SPA shell</html>").is_none());
        let f = well_known_finding(
            "assetlinks.json",
            r#"[{"target":{"package_name":"test.shop.app"}}]"#,
        )
        .unwrap();
        assert_eq!(f.evidence["apps"], serde_json::json!(["test.shop.app"]));
    }

    #[test]
    fn graphql_detection_and_inventory() {
        assert!(is_graphql(r#"{"data":{"__typename":"Query"}}"#));
        assert!(is_graphql(
            r#"{"errors":[{"message":"Must provide query string."}]}"#
        ));
        assert!(!is_graphql(r#"{"error":"not found"}"#) && !is_graphql("<html>"));
        assert_eq!(
            keys(&graphql_findings("/graphql", None)),
            ["graphql:/graphql"]
        );
        assert_eq!(
            keys(&graphql_findings(
                "/graphql",
                Some(r#"{"errors":[{"message":"introspection disabled"}]}"#)
            )),
            ["graphql:/graphql"]
        );
        let body = r#"{"data":{"__schema":{"queryType":{"fields":[{"name":"user"},{"name":"users"},{"name":"order"},
            {"name":"bad name\n"}]},"mutationType":{"fields":[{"name":"deleteUser"}]}}}}"#;
        let f = graphql_findings("/graphql", Some(body));
        assert_eq!(
            keys(&f),
            [
                "graphql-introspection:/graphql",
                "graphql-queries:/graphql:o",
                "graphql-queries:/graphql:u",
                "graphql-mutations:/graphql:d"
            ]
        );
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(
            f[2].evidence["fields"],
            serde_json::json!(["user", "users"])
        );
    }
}
