//! Cloud storage buckets referenced by the page: public listing and dangling (deleted) buckets.
//! Only buckets the site itself references are checked; names are never guessed.
use super::expo_util as u;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::Result;
use std::collections::BTreeSet;

pub struct Buckets;

const NAME: &str = "buckets";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Bucket {
    provider: &'static str,
    name: String,
    /// URL that lists the bucket when listing is public.
    list_url: String,
}

fn is_name(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_".contains(c))
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || ".-_".contains(c)
}

/// Run of name characters ending right before byte `i`.
fn left(s: &str, i: usize) -> &str {
    let start = s[..i].rfind(|c: char| !name_char(c)).map_or(0, |p| p + 1);
    &s[start..i]
}

/// Run of name characters starting at byte `i`.
fn right(s: &str, i: usize) -> &str {
    let end = s[i..]
        .find(|c: char| !name_char(c))
        .map_or(s.len(), |p| i + p);
    &s[i..end]
}

/// Bucket references in page text. Sorted and de-duplicated.
fn extract(text: &str) -> BTreeSet<Bucket> {
    let low = text.to_ascii_lowercase().replace("\\/", "/");
    let mut out = BTreeSet::new();
    let mut add = |provider: &'static str, name: &str, list_url: String| {
        let name = name.trim_matches('.');
        if is_name_with_slash(name) {
            out.insert(Bucket {
                provider,
                name: name.to_string(),
                list_url,
            });
        }
    };
    for (i, _) in low.match_indices(".amazonaws.com") {
        // <bucket>.s3[.-<region>].amazonaws.com  or  s3[.-<region>].amazonaws.com/<bucket>
        let host = left(&low, i);
        let labels: Vec<&str> = host.split('.').collect();
        let Some(s3) = labels
            .iter()
            .position(|l| *l == "s3" || l.starts_with("s3-"))
        else {
            continue;
        };
        let after = &low[i + ".amazonaws.com".len()..];
        if s3 > 0 {
            let name = labels[..s3].join(".");
            add(
                "s3",
                &name,
                format!("https://{host}.amazonaws.com/?max-keys=1"),
            );
        } else if let Some(rest) = after.strip_prefix('/') {
            let name = right(rest, 0);
            add(
                "s3",
                name,
                format!("https://{host}.amazonaws.com/{name}/?max-keys=1"),
            );
        }
    }
    for (i, m) in low.match_indices("storage.googleapis.com") {
        let before = left(&low, i);
        let after = &low[i + m.len()..];
        if before == "firebase" {
            if let Some(rest) = after.strip_prefix("/v0/b/") {
                let name = right(rest, 0);
                add(
                    "firebase",
                    name,
                    format!("https://firebasestorage.googleapis.com/v0/b/{name}/o?maxResults=1"),
                );
            }
        } else if let Some(name) = before.strip_suffix('.') {
            add(
                "gcs",
                name,
                format!("https://storage.googleapis.com/{name}?max-keys=1"),
            );
        } else if let Some(rest) = after.strip_prefix('/') {
            let name = right(rest, 0);
            add(
                "gcs",
                name,
                format!("https://storage.googleapis.com/{name}?max-keys=1"),
            );
        }
    }
    for (i, m) in low.match_indices(".blob.core.windows.net/") {
        let account = left(&low, i);
        let container = right(&low, i + m.len());
        if is_name(account) && is_name(container) && !container.contains('.') {
            let url = format!("https://{account}.blob.core.windows.net/{container}?restype=container&comp=list&maxresults=1");
            add("azure", &format!("{account}/{container}"), url);
        }
    }
    for (i, _) in low.match_indices(".digitaloceanspaces.com") {
        let host = left(&low, i);
        let labels: Vec<&str> = host.split('.').filter(|l| *l != "cdn").collect();
        if labels.len() >= 2 {
            let (name, region) = (
                labels[..labels.len() - 1].join("."),
                labels[labels.len() - 1],
            );
            add(
                "spaces",
                &name,
                format!("https://{name}.{region}.digitaloceanspaces.com/?max-keys=1"),
            );
        }
    }
    out
}

fn is_name_with_slash(s: &str) -> bool {
    s.split('/').all(is_name)
}

/// Pure verdict for one bucket's listing response.
fn analyze(b: &Bucket, r: &Response) -> Vec<Finding> {
    let body = r.text();
    let key = |kind: &str| format!("{kind}:{}:{}", b.provider, b.name);
    let mut out = vec![Finding::new(
        key("ref"),
        Severity::Info,
        format!("page references {} bucket", b.provider),
    )
    .with("bucket", b.name.as_str())];
    if !is_name_with_slash(&b.name) || r.status == 0 {
        return out;
    }
    let listing = r.status == 200
        && match b.provider {
            "azure" => body.contains("<EnumerationResults"),
            "firebase" => body.contains("\"items\"") || body.contains("\"prefixes\""),
            _ => body.contains("<ListBucketResult"),
        };
    if listing {
        out.push(
            Finding::new(
                key("listing"),
                Severity::High,
                format!("{} bucket is publicly listable", b.provider),
            )
            .with("bucket", b.name.as_str()),
        );
    }
    let gone = r.status == 404
        && match b.provider {
            "azure" | "firebase" => false,
            _ => body.contains("<Code>NoSuchBucket</Code>"),
        };
    if gone {
        out.push(
            Finding::new(
                key("dangling"),
                Severity::High,
                format!(
                    "referenced {} bucket does not exist (takeover risk)",
                    b.provider
                ),
            )
            .with("bucket", b.name.as_str()),
        );
    }
    out
}

/// Same-origin script URLs of the page, sorted.
fn scripts(html: &str, origin: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for part in html.split("<script").skip(1) {
        let tag = part.split('>').next().unwrap_or("");
        let Some(src) = u::between(tag, "src=\"", "\"") else {
            continue;
        };
        let url = if src.starts_with("//") {
            continue;
        } else if src.starts_with('/') {
            format!("{origin}{src}")
        } else if src.starts_with(&format!("{origin}/")) {
            src.to_string()
        } else {
            continue;
        };
        if url.len() < 300 && url.chars().all(|c| c.is_ascii_graphic()) {
            out.insert(url);
        }
    }
    out.into_iter().collect()
}

impl Scanner for Buckets {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "cloud buckets referenced by the page (S3, GCS, Azure, Firebase, Spaces): public listing, dangling bucket"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let root = u::root(target, ctx)?;
        let origin = u::origin(&target.url);
        let html = root.text();
        let mut found = extract(&html);
        let max_scripts = ctx.opt_int(NAME, target, "max_scripts", 4).max(0) as usize;
        for url in scripts(&html, &origin).into_iter().take(max_scripts) {
            let r = u::send(ctx, Request::get(&url).max_bytes(2_000_000));
            if r.status == 200 {
                found.extend(extract(&r.text()));
            }
        }
        let max = ctx.opt_int(NAME, target, "max_buckets", 8).max(0) as usize;
        let mut out = Vec::new();
        for b in found.into_iter().take(max) {
            let r = u::send(
                ctx,
                Request::get(&b.list_url).no_redirects().max_bytes(16_384),
            );
            out.extend(analyze(&b, &r));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use u::resp;

    #[test]
    fn extracts_each_provider_style() {
        let text = r#"
            <img src="https://my-assets.s3.amazonaws.com/a.png">
            <img src="https://My-Assets.s3.amazonaws.com/b.png">
            "https:\/\/logs.example.s3.eu-west-1.amazonaws.com\/x"
            url(https://s3.us-east-2.amazonaws.com/path-style/x.css)
            https://storage.googleapis.com/gcs-one/x  https://gcs-two.storage.googleapis.com/y
            https://firebasestorage.googleapis.com/v0/b/proj.appspot.com/o/f.png
            https://acct1.blob.core.windows.net/public/x.js
            https://media.nyc3.cdn.digitaloceanspaces.com/z
            https://ec2.amazonaws.com/ https://s3.amazonaws.com/ "#;
        let got: Vec<(&str, String)> = extract(text)
            .into_iter()
            .map(|b| (b.provider, b.name))
            .collect();
        assert_eq!(
            got,
            [
                ("azure", "acct1/public".to_string()),
                ("firebase", "proj.appspot.com".to_string()),
                ("gcs", "gcs-one".to_string()),
                ("gcs", "gcs-two".to_string()),
                ("s3", "logs.example".to_string()),
                ("s3", "my-assets".to_string()),
                ("s3", "path-style".to_string()),
                ("spaces", "media".to_string()),
            ]
        );
        let b = extract("https://s3.us-east-2.amazonaws.com/path-style/x")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            b.list_url,
            "https://s3.us-east-2.amazonaws.com/path-style/?max-keys=1"
        );
    }

    #[test]
    fn verdicts() {
        let b = extract("https://my-assets.s3.amazonaws.com/a")
            .into_iter()
            .next()
            .unwrap();
        let keys =
            |r: Response| -> Vec<String> { analyze(&b, &r).into_iter().map(|f| f.key).collect() };
        assert_eq!(
            keys(resp(403, &[], "<Error><Code>AccessDenied</Code>")),
            ["ref:s3:my-assets"]
        );
        assert_eq!(
            keys(resp(
                200,
                &[],
                "<?xml?><ListBucketResult><Name>my-assets</Name>"
            )),
            ["ref:s3:my-assets", "listing:s3:my-assets"]
        );
        assert_eq!(
            keys(resp(404, &[], "<Error><Code>NoSuchBucket</Code>")),
            ["ref:s3:my-assets", "dangling:s3:my-assets"]
        );
        assert_eq!(keys(resp(0, &[], "")), ["ref:s3:my-assets"]);
    }

    #[test]
    fn script_urls_are_same_origin_and_sorted() {
        let html = r#"<script src="/b.js"></script><script src="https://x.test/a.js"></script><script src="https://cdn.other/c.js"></script><script src="//cdn/d.js">"#;
        assert_eq!(
            scripts(html, "https://x.test"),
            ["https://x.test/a.js", "https://x.test/b.js"]
        );
    }
}
