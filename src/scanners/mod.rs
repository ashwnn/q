//! Scanner trait, shared context and the registry. See CONTRIBUTING.md.
use crate::config::{Config, Target};
use crate::finding::Finding;
use crate::http::{self, Request, Response};
use anyhow::Result;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

mod api;
mod archive;
mod blocklist;
mod buckets;
mod cors;
mod ct;
mod dns;
mod dnsq;
mod domutil;
mod email;
mod expo_util;
mod exposure;
mod extcmd;
mod fingerprint;
mod gitleaks;
mod headers;
mod httpconf;
mod httpx;
mod js;
mod jscollect;
mod jsleaks;
mod jslibs;
mod jslint;
mod jssecrets;
mod leaks;
mod lookalike;
mod nuclei;
mod osint;
mod page;
mod ports;
mod rdap;
mod shodan;
mod subdomains;
mod subfinder;
mod takeover;
mod thirdparty;
mod tls;
mod wellknown;

/// Every scanner, in name order. Add one line here per new scanner module.
pub fn all() -> Vec<Box<dyn Scanner>> {
    let mut v: Vec<Box<dyn Scanner>> = vec![
        Box::new(api::Api),
        Box::new(archive::Archive),
        Box::new(blocklist::Blocklist),
        Box::new(buckets::Buckets),
        Box::new(cors::Cors),
        Box::new(ct::Ct),
        Box::new(dns::Dns),
        Box::new(email::Email),
        Box::new(exposure::Exposure),
        Box::new(fingerprint::Fingerprint),
        Box::new(gitleaks::Gitleaks),
        Box::new(headers::Headers),
        Box::new(httpconf::HttpConf),
        Box::new(httpx::Httpx),
        Box::new(js::Js),
        Box::new(jsleaks::JsLeaks),
        Box::new(jslibs::JsLibs),
        Box::new(jslint::JsLint),
        Box::new(jssecrets::JsSecrets),
        Box::new(leaks::Leaks),
        Box::new(lookalike::Lookalike),
        Box::new(nuclei::Nuclei),
        Box::new(page::Page),
        Box::new(ports::Ports),
        Box::new(rdap::Rdap),
        Box::new(shodan::Shodan),
        Box::new(subdomains::Subdomains),
        Box::new(subfinder::Subfinder),
        Box::new(takeover::Takeover),
        Box::new(thirdparty::ThirdParty),
        Box::new(tls::Tls),
        Box::new(wellknown::WellKnown),
    ];
    v.sort_by_key(|s| s.name());
    v
}

pub trait Scanner: Send + Sync {
    /// Short id used in q.toml and stored on findings.
    fn name(&self) -> &'static str;
    /// One line for `q list`.
    fn description(&self) -> &'static str;
    /// External binaries; the scanner is skipped (previous findings carried) when one is missing.
    fn requires(&self) -> &'static [&'static str] {
        &[]
    }
    /// Must return identical findings on two runs against an unchanged target.
    /// `Err` = the scanner as a whole failed: recorded as an error, previous findings are carried.
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>>;
}

pub struct Context {
    pub config: Config,
    cache: Mutex<HashMap<String, Arc<Response>>>,
}

impl Context {
    pub fn new(config: Config) -> Context {
        Context {
            config,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Plain GET, cached for the whole run and shared across scanners.
    pub fn fetch(&self, url: &str) -> Arc<Response> {
        if let Some(r) = self.cache.lock().unwrap().get(url) {
            return r.clone();
        }
        let r = Arc::new(self.send(Request::get(url)));
        self.cache
            .lock()
            .unwrap()
            .insert(url.to_string(), r.clone());
        r
    }

    /// Uncached request with custom method/headers; config timeout and user agent are applied.
    pub fn send(&self, mut req: Request) -> Response {
        req.timeout_secs = self.config.timeout_secs;
        if req.user_agent.is_empty() {
            req.user_agent = self.config.user_agent.clone();
        }
        http::send(&req)
    }

    pub fn opt<'a>(
        &'a self,
        scanner: &str,
        target: &'a Target,
        name: &str,
    ) -> Option<&'a toml::Value> {
        self.config.opt(scanner, target, name)
    }
    pub fn opt_bool(&self, scanner: &str, target: &Target, name: &str, default: bool) -> bool {
        self.opt(scanner, target, name)
            .and_then(|v| v.as_bool())
            .unwrap_or(default)
    }
    pub fn opt_int(&self, scanner: &str, target: &Target, name: &str, default: i64) -> i64 {
        self.opt(scanner, target, name)
            .and_then(|v| v.as_integer())
            .unwrap_or(default)
    }
    pub fn opt_str(&self, scanner: &str, target: &Target, name: &str, default: &str) -> String {
        self.opt(scanner, target, name)
            .and_then(|v| v.as_str())
            .unwrap_or(default)
            .to_string()
    }
    pub fn opt_list(&self, scanner: &str, target: &Target, name: &str) -> Vec<String> {
        self.opt(scanner, target, name)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Locate an external tool: `<repo>/bin` first, then PATH.
    pub fn which(&self, bin: &str) -> Option<PathBuf> {
        which(&self.config, bin)
    }
}

pub fn which(config: &Config, bin: &str) -> Option<PathBuf> {
    let local = config.root.join("bin").join(bin);
    if local.is_file() {
        return Some(local);
    }
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(bin))
            .find(|f| f.is_file())
    })
}
