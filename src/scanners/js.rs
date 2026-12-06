//! JavaScript inventory and exposed source maps. Collection is shared with the other client-side
//! scanners (see jscollect.rs); keys never contain hashed filenames, so a redeploy does not flap.
use super::jscollect::{bucket, cap, collected, set_hash, Collected};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub struct Js;

impl Scanner for Js {
    fn name(&self) -> &'static str {
        "js"
    }
    fn description(&self) -> &'static str {
        "JavaScript bundle inventory, exposed source maps, development builds"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let c = collected(target, ctx)?;
        Ok(analyze(&c))
    }
}

const DEV_MARKERS: &[(&str, &str)] = &[
    ("react-dom.development.js", "react"),
    ("react.development.js", "react"),
    ("You are running Vue in development mode", "vue"),
    ("You are running a development build of Vue", "vue"),
    ("webpack-dev-server/client", "webpack-dev-server"),
    ("/@vite/client", "vite"),
    ("/@react-refresh", "vite"),
];

fn framework(c: &Collected) -> &'static str {
    let any = |needle: &str| {
        c.scripts.iter().any(|s| s.url.contains(needle))
            || c.pages.iter().any(|p| p.html_lower.contains(needle))
    };
    if any("/_next/") {
        "next"
    } else if any("/_nuxt/") {
        "nuxt"
    } else if any("/_app/immutable/") {
        "sveltekit"
    } else if any("ng-version=") {
        "angular"
    } else if any("/static/js/main.") {
        "cra"
    } else if c
        .scripts
        .iter()
        .any(|s| s.first_party && s.url.contains("/assets/"))
    {
        "vite"
    } else {
        "unknown"
    }
}

pub fn analyze(c: &Collected) -> Vec<Finding> {
    let mut out = Vec::new();
    let names: BTreeSet<&str> = c
        .scripts
        .iter()
        .filter(|s| s.first_party && (s.fetched || s.declared))
        .map(|s| s.norm.as_str())
        .collect();
    out.push(
        Finding::new(
            "inventory",
            Severity::Info,
            "first-party JavaScript bundle set",
        )
        .with("count", bucket(names.len()))
        .with("framework", framework(c))
        .with("names", cap(names.iter(), 12))
        .with("set", set_hash(names.iter())),
    );
    if c.inline_count > 0 {
        let handlers = c.pages.iter().any(|p| {
            ["onclick=", "onload=", "onerror=", "onsubmit="]
                .iter()
                .any(|h| p.html_lower.contains(h))
        });
        out.push(
            Finding::new("inline", Severity::Info, "inline scripts on the page")
                .with("count", bucket(c.inline_count))
                .with("inline_handlers", handlers),
        );
    }
    for l in &c.limits {
        out.push(Finding::new(
            format!("limit:{l}"),
            Severity::Info,
            format!("collection limit reached ({l}); coverage is partial"),
        ));
    }

    // One finding per normalized script name, merged across chunks that share it.
    type Merged<'a> = (BTreeSet<&'a str>, usize, bool, BTreeSet<&'a str>);
    let mut maps: BTreeMap<&str, Merged> = BTreeMap::new();
    let (mut abs, mut pkgs) = (BTreeSet::new(), BTreeSet::new());
    for m in &c.maps {
        let e = maps.entry(&m.script).or_default();
        e.0.extend(m.via.iter());
        e.1 = e.1.max(m.sources);
        e.2 |= m.has_content;
        e.3.extend(m.roots.iter().map(|s| s.as_str()));
        abs.extend(m.abs_paths.iter());
        pkgs.extend(m.packages.iter());
    }
    for (name, (via, sources, content, roots)) in maps {
        let (sev, what) = if content {
            (Severity::Medium, "public source map with original sources")
        } else {
            (Severity::Low, "public source map")
        };
        out.push(
            Finding::new(format!("map:{name}"), sev, format!("{what}: {name}"))
                .with("via", via.into_iter().collect::<Vec<_>>())
                .with("sources", bucket(sources))
                .with("has_content", content)
                .with("roots", cap(roots, 5)),
        );
    }
    if !abs.is_empty() {
        out.push(
            Finding::new(
                "map-paths",
                Severity::Low,
                "source map leaks build machine paths",
            )
            .with("paths", cap(abs, 3)),
        );
    }
    if !pkgs.is_empty() {
        out.push(
            Finding::new(
                "deps",
                Severity::Info,
                "npm packages named in public source maps",
            )
            .with("count", bucket(pkgs.len()))
            .with("packages", cap(pkgs.iter(), 12))
            .with("set", set_hash(pkgs.iter())),
        );
    }

    let mut dev = BTreeSet::new();
    for (marker, id) in DEV_MARKERS {
        let lower = marker.to_ascii_lowercase();
        if c.sources.iter().any(|s| s.text.contains(marker))
            || c.pages.iter().any(|p| p.html_lower.contains(&lower))
        {
            dev.insert(*id);
        }
    }
    if !dev.is_empty() {
        out.push(
            Finding::new(
                "dev-build",
                Severity::Medium,
                "development build or dev server served to visitors",
            )
            .with("markers", dev.into_iter().collect::<Vec<_>>()),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::jscollect::fixture;
    use super::*;

    #[test]
    fn inventory_and_maps() {
        let f = analyze(&fixture::deploy_a());
        let get = |k: &str| {
            f.iter()
                .find(|x| x.key == k)
                .unwrap_or_else(|| panic!("{k} missing"))
        };
        assert_eq!(get("inventory").evidence["framework"], "cra");
        let m = get("map:static/js/main.js");
        assert_eq!(m.severity, Severity::Medium);
        assert_eq!(m.evidence["has_content"], true);
        assert_eq!(get("map-paths").evidence["paths"][0], "/home/builder/app");
        assert_eq!(get("deps").evidence["packages"][1], "left-pad");
        assert!(!f.iter().any(|x| x.key.starts_with("map:assets/index")));
    }

    #[test]
    fn redeploy_changes_nothing() {
        assert_eq!(analyze(&fixture::deploy_a()), analyze(&fixture::deploy_b()));
    }

    #[test]
    fn bundle_set_change_is_one_changed_finding() {
        let a = analyze(&fixture::deploy_a());
        let mut c = fixture::deploy_b();
        c.scripts.push(super::super::jscollect::Script {
            norm: "assets/checkout.js".into(),
            first_party: true,
            fetched: true,
            ..Default::default()
        });
        let b = analyze(&c);
        let changed: Vec<&str> = a
            .iter()
            .zip(&b)
            .filter(|(x, y)| x != y)
            .map(|(x, _)| x.key.as_str())
            .collect();
        assert_eq!((a.len(), changed), (b.len(), vec!["inventory"]));
    }
}
