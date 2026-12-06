//! Cloud storage buckets named after the target or referenced by its home page: does the bucket
//! exist, and does it allow anonymous listing? One GET per candidate with `max-keys=0`, so no
//! object names are ever read. The candidate set is small and fixed; this is not a brute force.
use super::osint::{capped, clean, is_public_name, registrable, source};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

pub struct Buckets;

const SUFFIXES: &[&str] = &[
    "assets", "static", "media", "uploads", "files", "backup", "backups", "data", "dev", "staging",
    "prod",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provider {
    S3,
    Gcs,
}

impl Provider {
    fn label(self) -> &'static str {
        match self {
            Provider::S3 => "s3",
            Provider::Gcs => "gcs",
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Access {
    Missing,
    Private,
    Listable,
    /// S3 answered "wrong region"; retry on the named regional endpoint.
    Region(String),
}

fn valid_name(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.ends_with(|c: char| c.is_ascii_alphanumeric())
}

/// Bounded candidate names derived from the host: the domain, its label, and label-suffix pairs.
pub fn candidates(host: &str, suffixes: &[String], extra: &[String]) -> Vec<String> {
    let domain = registrable(host);
    let label = domain.split('.').next().unwrap_or("").to_string();
    let mut v = vec![domain.clone(), domain.replace('.', "-"), label.clone()];
    if host != domain && host.strip_prefix("www.") != Some(domain.as_str()) {
        v.push(host.to_string());
        v.push(host.replace('.', "-"));
    }
    v.extend(suffixes.iter().map(|s| format!("{label}-{s}")));
    v.extend(extra.iter().map(|s| s.to_ascii_lowercase()));
    v.retain(|s| valid_name(s));
    v.sort();
    v.dedup();
    v
}

/// Buckets referenced in page HTML: `<b>.s3[.region].amazonaws.com`, `s3.amazonaws.com/<b>`,
/// `storage.googleapis.com/<b>`, `<b>.storage.googleapis.com`.
pub fn referenced(html: &str) -> Vec<(Provider, String)> {
    let mut out = Vec::new();
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    let before = |i: usize| -> String {
        let s: String = html[..i]
            .chars()
            .rev()
            .take_while(|c| name_char(*c))
            .collect();
        s.chars().rev().collect::<String>().to_ascii_lowercase()
    };
    let after = |i: usize| -> String {
        html[i..]
            .chars()
            .take_while(|c| name_char(*c))
            .collect::<String>()
            .to_ascii_lowercase()
    };
    for (i, _) in html.match_indices(".amazonaws.com") {
        let host = before(i); // e.g. "bucket.s3.eu-west-1" or "s3" or "bucket.s3"
        let labels: Vec<&str> = host.split('.').collect();
        if let Some(p) = labels
            .iter()
            .position(|l| *l == "s3" || l.starts_with("s3-"))
        {
            if p > 0 {
                out.push((Provider::S3, labels[..p].join(".")));
            } else if let Some(rest) = html[i + 14..].strip_prefix('/') {
                let off = html.len() - rest.len();
                out.push((Provider::S3, after(off)));
            }
        }
    }
    for (i, m) in html.match_indices("storage.googleapis.com") {
        let sub = before(i);
        if let Some(b) = sub.strip_suffix('.') {
            out.push((Provider::Gcs, b.to_string()));
        } else if let Some(rest) = html[i + m.len()..].strip_prefix('/') {
            out.push((Provider::Gcs, after(html.len() - rest.len())));
        }
    }
    out.retain(|(_, n)| valid_name(n));
    out.sort();
    out.dedup();
    out
}

/// Interpret a bucket-root response. `Err` when the provider answer is not one we understand.
pub fn classify(r: &Response) -> Result<Access> {
    let body = r.text();
    Ok(match r.status {
        200 if body.contains("<ListBucketResult") => Access::Listable,
        200 | 401 | 403 => Access::Private,
        404 => Access::Missing,
        400 if body.contains("InvalidBucketName") => Access::Missing,
        301 | 307 | 400 => match r.header("x-amz-bucket-region") {
            Some(region)
                if region
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-') =>
            {
                Access::Region(region.to_string())
            }
            _ => bail!("unexpected bucket response HTTP {}", r.status),
        },
        s => bail!("unexpected bucket response HTTP {s}"),
    })
}

fn check(ctx: &Context, p: Provider, name: &str) -> Result<Access> {
    let get = |url: String| {
        source(
            ctx,
            p.label(),
            Request::get(&url).no_redirects().max_bytes(4096),
        )
    };
    match p {
        Provider::Gcs => classify(&get(format!(
            "https://storage.googleapis.com/{name}?max-keys=0"
        ))?),
        Provider::S3 => {
            match classify(&get(format!("https://s3.amazonaws.com/{name}?max-keys=0"))?)? {
                Access::Region(region) => {
                    match classify(&get(format!(
                        "https://s3.{region}.amazonaws.com/{name}?max-keys=0"
                    ))?)? {
                        Access::Region(_) => bail!("s3 region redirect loop"),
                        a => Ok(a),
                    }
                }
                a => Ok(a),
            }
        }
    }
}

/// `from_page` = the target's own HTML references the bucket, so ownership is likely.
pub fn finding(p: Provider, name: &str, access: &Access, from_page: bool) -> Option<Finding> {
    let (sev, what) = match (access, from_page) {
        (Access::Listable, true) => (Severity::High, "allows public listing"),
        (Access::Listable, false) => (
            Severity::Medium,
            "allows public listing (confirm it is yours)",
        ),
        (Access::Private, _) => (Severity::Info, "exists, listing denied"),
        _ => return None,
    };
    let name = clean(name, 63);
    Some(
        Finding::new(
            format!("{}:{name}", p.label()),
            sev,
            format!("{} bucket {name} {what}", p.label()),
        )
        .with(
            "access",
            if *access == Access::Listable {
                "listable"
            } else {
                "private"
            },
        )
        .with("source", if from_page { "page" } else { "name" }),
    )
}

/// Listable buckets and page-referenced buckets get their own finding; guessed names that merely
/// exist share one sorted list per provider, because a common word exists under many names.
pub fn report(checked: &[(Provider, String, Access, bool)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut exists: BTreeMap<Provider, Vec<String>> = BTreeMap::new();
    for (p, name, access, from_page) in checked {
        if *access == Access::Private && !from_page {
            exists.entry(*p).or_default().push(name.clone());
        } else {
            out.extend(finding(*p, name, access, *from_page));
        }
    }
    for (p, names) in exists {
        out.push(
            Finding::new(
                format!("exists:{}", p.label()),
                Severity::Info,
                format!("{} buckets named after the target exist, listing denied (ownership unverified)", p.label()),
            )
            .with("names", capped(names, 15)),
        );
    }
    out
}

impl Scanner for Buckets {
    fn name(&self) -> &'static str {
        "buckets"
    }
    fn description(&self) -> &'static str {
        "S3/GCS buckets named after the target or referenced by its page: existence and public listing"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let n = self.name();
        let host = target.host().to_ascii_lowercase();
        // name -> referenced by the page?
        let mut todo: BTreeMap<(Provider, String), bool> = BTreeMap::new();
        if is_public_name(&host) && ctx.opt_bool(n, target, "guess", true) {
            let mut suffixes = ctx.opt_list(n, target, "suffixes");
            if suffixes.is_empty() {
                suffixes = SUFFIXES.iter().map(|s| s.to_string()).collect();
            }
            suffixes.truncate(30);
            for name in candidates(&host, &suffixes, &ctx.opt_list(n, target, "names")) {
                for p in [Provider::S3, Provider::Gcs] {
                    todo.insert((p, name.clone()), false);
                }
            }
        }
        let home = ctx.fetch(&target.url);
        if home.status == 0 {
            bail!("target unreachable");
        }
        for key in referenced(&home.text()).into_iter().take(20) {
            todo.insert(key, true);
        }
        let mut checked = Vec::new();
        for ((p, name), from_page) in &todo {
            checked.push((*p, name.clone(), check(ctx, *p, name)?, *from_page));
        }
        Ok(report(&checked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str, headers: &[(&str, &str)]) -> Response {
        Response {
            status,
            body: body.as_bytes().to_vec(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn candidate_set_is_bounded_and_valid() {
        let sfx: Vec<String> = SUFFIXES.iter().map(|s| s.to_string()).collect();
        let c = candidates(
            "www.example.co.uk",
            &sfx,
            &["Team-Share".into(), "x".into()],
        );
        assert_eq!(c.len(), 3 + SUFFIXES.len() + 1);
        for want in [
            "example",
            "example.co.uk",
            "example-co-uk",
            "example-backup",
            "team-share",
        ] {
            assert!(c.iter().any(|x| x == want), "{want} not in {c:?}");
        }
        let c = candidates("app.example.com", &[], &[]);
        assert_eq!(
            c,
            [
                "app-example-com",
                "app.example.com",
                "example",
                "example-com",
                "example.com"
            ]
        );
    }

    #[test]
    fn extracts_referenced_buckets() {
        let html = r#"<img src="https://acme-media.s3.eu-west-1.amazonaws.com/a.png">
            <a href="https://s3.amazonaws.com/acme-legacy/x"> <script src="//Acme-JS.s3.amazonaws.com/a.js">
            <a href="https://storage.googleapis.com/acme-gcs/o"> https://acme-web.storage.googleapis.com/i
            https://lambda.us-east-1.amazonaws.com/ https://storage.googleapis.com/"#;
        assert_eq!(
            referenced(html),
            [
                (Provider::S3, "acme-js".to_string()),
                (Provider::S3, "acme-legacy".to_string()),
                (Provider::S3, "acme-media".to_string()),
                (Provider::Gcs, "acme-gcs".to_string()),
                (Provider::Gcs, "acme-web".to_string()),
            ]
        );
    }

    #[test]
    fn classifies_provider_answers() {
        assert_eq!(
            classify(&resp(404, "<Code>NoSuchBucket</Code>", &[])).unwrap(),
            Access::Missing
        );
        assert_eq!(
            classify(&resp(403, "<Code>AccessDenied</Code>", &[])).unwrap(),
            Access::Private
        );
        assert_eq!(
            classify(&resp(200, "<ListBucketResult xmlns=", &[])).unwrap(),
            Access::Listable
        );
        assert_eq!(
            classify(&resp(301, "", &[("x-amz-bucket-region", "us-west-2")])).unwrap(),
            Access::Region("us-west-2".into())
        );
        assert!(classify(&resp(500, "", &[])).is_err());
        assert!(classify(&resp(301, "", &[])).is_err());
    }

    #[test]
    fn findings_only_for_existing_buckets() {
        assert!(finding(Provider::S3, "acme", &Access::Missing, false).is_none());
        let f = finding(Provider::S3, "acme", &Access::Listable, true).unwrap();
        assert_eq!((f.key.as_str(), f.severity), ("s3:acme", Severity::High));
        let f = finding(Provider::Gcs, "acme", &Access::Listable, false).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        let checked = [
            (Provider::S3, "acme-dev".to_string(), Access::Private, false),
            (Provider::S3, "acme".to_string(), Access::Private, false),
            (Provider::S3, "acme-cdn".to_string(), Access::Private, true),
            (Provider::Gcs, "acme".to_string(), Access::Missing, false),
        ];
        let f = report(&checked);
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["s3:acme-cdn", "exists:s3"]);
        assert_eq!(
            f[1].evidence["names"],
            serde_json::json!(["acme", "acme-dev"])
        );
    }
}
