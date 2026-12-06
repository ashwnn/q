//! Exposed sensitive files and paths, verified by content so soft-404 pages produce no findings.
use super::expo_util::{self as u, Baseline};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Response;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use Severity::{Critical, High, Info, Low, Medium};

pub struct Exposure;

const NAME: &str = "exposure";

/// What proves that a 200 response really is the file the path suggests.
#[derive(Clone, Copy)]
enum Sig {
    /// Body starts with these bytes.
    Magic(&'static [u8]),
    /// Lower-cased body contains every needle.
    All(&'static [&'static str]),
    /// Lower-cased body contains at least one needle.
    Any(&'static [&'static str]),
    /// Custom check on the body text; returns stable detail for evidence.
    Check(fn(&str) -> Option<Hit>),
    /// 401 whose WWW-Authenticate contains the needle.
    Realm(&'static str),
    /// Response carries this header.
    Header(&'static str),
}

#[derive(Default)]
struct Hit {
    detail: String,
    /// Raise severity one step (e.g. a .env that holds secrets).
    escalate: bool,
}

struct Probe {
    group: &'static str,
    path: String,
    severity: Severity,
    what: &'static str,
    sig: Sig,
    /// The real resource is an HTML page; otherwise HTML responses are rejected.
    html: bool,
}

fn hit(detail: impl Into<String>) -> Option<Hit> {
    Some(Hit {
        detail: detail.into(),
        escalate: false,
    })
}

fn git_head(b: &str) -> Option<Hit> {
    let t = b.trim();
    if t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return hit("detached");
    }
    let r = t.strip_prefix("ref: refs/")?;
    (r.len() < 120
        && r.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)))
    .then(|| hit(format!("refs/{r}")))?
}

fn env_file(b: &str) -> Option<Hit> {
    const SECRET: &[&str] = &[
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "TOKEN",
        "KEY",
        "DATABASE_URL",
        "PRIVATE",
        "DSN",
    ];
    let (mut names, mut lines, mut escalate) = (BTreeSet::new(), 0, false);
    for l in b
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        lines += 1;
        let l = l.strip_prefix("export ").unwrap_or(l);
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.is_empty()
            || k.chars().next().is_some_and(|c| c.is_ascii_digit())
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let up = k.to_ascii_uppercase();
        escalate |= !v.trim().is_empty() && SECRET.iter().any(|s| up.contains(s));
        names.insert(k.to_string());
    }
    if names.is_empty() || names.len() * 2 < lines {
        return None;
    }
    let shown: Vec<&str> = names.iter().take(8).map(String::as_str).collect();
    Some(Hit {
        detail: u::clean(&shown.join(","), 160),
        escalate,
    })
}

fn htpasswd(b: &str) -> Option<Hit> {
    let l = b.lines().next()?.trim();
    let (user, hash) = l.split_once(':')?;
    let ok = !user.is_empty()
        && !user.contains(char::is_whitespace)
        && ([
            "$apr1$", "$2y$", "$2a$", "$2b$", "{SHA}", "$1$", "$5$", "$6$",
        ]
        .iter()
        .any(|p| hash.starts_with(p))
            || (hash.len() == 13
                && hash
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "./".contains(c))));
    ok.then(Hit::default)
}

fn url_creds(b: &str) -> Option<Hit> {
    b.lines()
        .any(|l| {
            let l = l.trim();
            l.starts_with("http")
                && l.split_once("://").is_some_and(|(_, r)| {
                    r.split('@').next().is_some_and(|c| c.contains(':')) && r.contains('@')
                })
        })
        .then(Hit::default)
}

fn sql_dump(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    [
        "-- mysql dump",
        "-- postgresql database dump",
        "-- phpmyadmin sql dump",
        "create table",
        "insert into",
    ]
    .iter()
    .any(|n| l.contains(n))
    .then(Hit::default)
}

fn svn_entries(b: &str) -> Option<Hit> {
    let l = b.lines().next()?.trim();
    (!l.is_empty() && l.len() <= 3 && l.chars().all(|c| c.is_ascii_digit()) && b.contains("svn"))
        .then(Hit::default)
}

fn phpinfo(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    if !(l.contains("phpinfo()") && l.contains("php version")) {
        return None;
    }
    hit(u::version_after(&l, "php version ").unwrap_or_default())
}

fn line_starts(b: &str, prefixes: &[&str]) -> bool {
    b.lines().any(|l| {
        prefixes
            .iter()
            .any(|p| l.trim_start().to_ascii_lowercase().starts_with(p))
    })
}

fn dockerfile(b: &str) -> Option<Hit> {
    (line_starts(b, &["from "])
        && line_starts(b, &["run ", "cmd ", "copy ", "entrypoint ", "expose "]))
    .then(Hit::default)
}

fn gemfile(b: &str) -> Option<Hit> {
    (line_starts(b, &["source "]) && line_starts(b, &["gem "])).then(Hit::default)
}

fn go_mod(b: &str) -> Option<Hit> {
    line_starts(b, &["module "]).then(Hit::default)
}

fn requirements(b: &str) -> Option<Hit> {
    let lines: Vec<&str> = b
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let ok = |l: &&str| {
        let name: String = l
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "._-[]".contains(*c))
            .collect();
        !name.is_empty()
            && (name.len() == l.len()
                || l[name.len()..]
                    .trim_start()
                    .starts_with(['=', '<', '>', '~', '!', ';', '@']))
    };
    (!lines.is_empty()
        && lines.len() < 500
        && lines.iter().all(ok)
        && lines.iter().any(|l| l.contains("==") || l.contains(">=")))
    .then(Hit::default)
}

fn json_object(b: &str) -> Option<Hit> {
    let t = b.trim();
    (t.starts_with('{') && t.ends_with('}') && t.contains("\":")).then(Hit::default)
}

fn openapi(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    let json = (l.contains("\"swagger\"") || l.contains("\"openapi\"")) && l.contains("\"paths\"");
    let yaml = line_starts(b, &["openapi:", "swagger:"]) && line_starts(b, &["paths:"]);
    (json || yaml).then(Hit::default)
}

fn graphql_ui(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    (l.contains("graphql")
        && ["graphiql", "playground", "altair", "sandbox"]
            .iter()
            .any(|n| l.contains(n)))
    .then(Hit::default)
}

fn prometheus(b: &str) -> Option<Hit> {
    (line_starts(b, &["# help "]) && line_starts(b, &["# type "])).then(Hit::default)
}

fn health(b: &str) -> Option<Hit> {
    let l: String = b.to_ascii_lowercase().split_whitespace().collect();
    (l.contains("\"status\":\"up\"") || l.contains("\"status\":\"down\"")).then(Hit::default)
}

fn login_form(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    (l.contains("type=\"password\"")
        || l.contains("type='password'")
        || l.contains("type=password"))
    .then(Hit::default)
}

fn crossdomain(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    (l.contains("<allow-access-from") && (l.contains("domain=\"*\"") || l.contains("domain='*'")))
        .then(Hit::default)
}

fn cat_indices(b: &str) -> Option<Hit> {
    b.lines()
        .next()
        .is_some_and(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.len() >= 6
                && ["green", "yellow", "red"].contains(&w[0])
                && ["open", "close"].contains(&w[1])
        })
        .then(Hit::default)
}

fn dir_listing(b: &str) -> Option<Hit> {
    let l = b.to_ascii_lowercase();
    [
        "<title>index of /",
        "<h1>index of /",
        "directory listing for /",
        "<title>directory listing for",
        "[to parent directory]",
        "<title>listing directory",
    ]
    .iter()
    .any(|n| l.contains(n))
    .then(Hit::default)
}

const ZIP: Sig = Sig::Magic(b"PK\x03\x04");
const GZIP: Sig = Sig::Magic(b"\x1f\x8b");
const SQLITE: Sig = Sig::Magic(b"SQLite format 3");
const PRIVATE_KEY: Sig = Sig::All(&["-----begin", "private key-----"]);

/// The fixed probe list, in a deterministic order. `host` adds a few backup names derived from it.
fn probes(host: &str) -> Vec<Probe> {
    let mut v: Vec<Probe> = Vec::new();
    let mut add = |group: &'static str, path: &str, severity, what: &'static str, sig, html| {
        v.push(Probe {
            group,
            path: path.to_string(),
            severity,
            what,
            sig,
            html,
        })
    };

    add(
        "vcs",
        "/.git/HEAD",
        High,
        "git repository exposed",
        Sig::Check(git_head),
        false,
    );
    add(
        "vcs",
        "/.git/config",
        High,
        "git config exposed",
        Sig::All(&["[core]", "repositoryformatversion"]),
        false,
    );
    add(
        "vcs",
        "/.svn/wc.db",
        High,
        "subversion working copy exposed",
        SQLITE,
        false,
    );
    add(
        "vcs",
        "/.svn/entries",
        Medium,
        "subversion metadata exposed",
        Sig::Check(svn_entries),
        false,
    );
    add(
        "vcs",
        "/.hg/requires",
        Medium,
        "mercurial repository exposed",
        Sig::Any(&["revlogv1", "dotencode", "fncache"]),
        false,
    );

    for p in [
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.env.prod",
        "/.env.development",
        "/.env.dev",
        "/.env.staging",
        "/.env.backup",
        "/.env.bak",
        "/.env.old",
        "/.env.save",
    ] {
        add(
            "env",
            p,
            High,
            "environment file exposed",
            Sig::Check(env_file),
            false,
        );
    }
    add(
        "env",
        "/.env.example",
        Low,
        "environment template exposed",
        Sig::Check(env_file),
        false,
    );

    add(
        "secrets",
        "/.aws/credentials",
        Critical,
        "AWS credentials file exposed",
        Sig::All(&["aws_access_key_id"]),
        false,
    );
    add(
        "secrets",
        "/.git-credentials",
        Critical,
        "git credentials exposed",
        Sig::Check(url_creds),
        false,
    );
    add(
        "secrets",
        "/.npmrc",
        High,
        "npm auth config exposed",
        Sig::Any(&["_authtoken", "_auth=", "_password"]),
        false,
    );
    add(
        "secrets",
        "/.netrc",
        High,
        "netrc credentials exposed",
        Sig::All(&["machine", "login", "password"]),
        false,
    );
    add(
        "secrets",
        "/.htpasswd",
        High,
        "htpasswd file exposed",
        Sig::Check(htpasswd),
        false,
    );
    for p in ["/id_rsa", "/.ssh/id_rsa", "/server.key", "/privkey.pem"] {
        add(
            "secrets",
            p,
            Critical,
            "private key exposed",
            PRIVATE_KEY,
            false,
        );
    }
    add(
        "secrets",
        "/.docker/config.json",
        High,
        "docker registry auth exposed",
        Sig::All(&["\"auths\""]),
        false,
    );
    add(
        "secrets",
        "/terraform.tfstate",
        Critical,
        "terraform state exposed",
        Sig::All(&["\"terraform_version\""]),
        false,
    );
    add(
        "secrets",
        "/credentials.json",
        High,
        "credentials file exposed",
        Sig::Any(&["\"private_key\"", "\"client_secret\""]),
        false,
    );

    let label = host.split('.').find(|l| *l != "www").unwrap_or("");
    let mut names: Vec<String> = ["backup", "site", "www", "db", "dump", "database"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for n in [host, label] {
        let valid = n.len() > 1
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
        if valid && !names.iter().any(|x| x == n) && n.parse::<std::net::IpAddr>().is_err() {
            names.push(n.to_string());
        }
    }
    for n in &names {
        add(
            "backup",
            &format!("/{n}.zip"),
            High,
            "backup archive exposed",
            ZIP,
            false,
        );
        add(
            "backup",
            &format!("/{n}.tar.gz"),
            High,
            "backup archive exposed",
            GZIP,
            false,
        );
        add(
            "backup",
            &format!("/{n}.sql"),
            High,
            "database dump exposed",
            Sig::Check(sql_dump),
            false,
        );
    }
    for p in ["/backup.sql.gz", "/dump.sql.gz"] {
        add("backup", p, High, "database dump exposed", GZIP, false);
    }
    for p in ["/db.sqlite", "/db.sqlite3", "/database.sqlite"] {
        add("backup", p, High, "sqlite database exposed", SQLITE, false);
    }

    for p in [
        "/wp-config.php.bak",
        "/wp-config.php~",
        "/wp-config.php.old",
        "/wp-config.php.save",
        "/wp-config.php.txt",
        "/wp-config.bak",
    ] {
        add(
            "config",
            p,
            Critical,
            "WordPress config backup exposed",
            Sig::All(&["db_password"]),
            false,
        );
    }
    for p in ["/config.php.bak", "/index.php.bak", "/index.php~"] {
        add(
            "config",
            p,
            High,
            "PHP source backup exposed",
            Sig::All(&["<?php"]),
            false,
        );
    }
    add(
        "config",
        "/web.config",
        Medium,
        "IIS web.config exposed",
        Sig::All(&["<configuration"]),
        false,
    );
    add(
        "config",
        "/.htaccess",
        Low,
        "htaccess exposed",
        Sig::Any(&[
            "rewriteengine",
            "rewriterule",
            "deny from",
            "require all",
            "<ifmodule",
        ]),
        false,
    );
    add(
        "config",
        "/config.json",
        Medium,
        "config file with credentials exposed",
        Sig::Any(&["\"password\"", "\"secret\"", "\"api_key\""]),
        false,
    );
    for p in ["/config.yml", "/config.yaml"] {
        add(
            "config",
            p,
            Medium,
            "config file with credentials exposed",
            Sig::Any(&["password:", "secret:", "api_key:"]),
            false,
        );
    }
    add(
        "config",
        "/config/database.yml",
        High,
        "database config exposed",
        Sig::All(&["adapter:"]),
        false,
    );
    add(
        "config",
        "/application.properties",
        High,
        "Spring config exposed",
        Sig::Any(&["spring.", "datasource"]),
        false,
    );
    add(
        "config",
        "/application.yml",
        High,
        "Spring config exposed",
        Sig::Any(&["spring:", "datasource:"]),
        false,
    );
    add(
        "config",
        "/appsettings.json",
        High,
        "ASP.NET settings exposed",
        Sig::Any(&["\"connectionstrings\"", "\"logging\""]),
        false,
    );
    add(
        "config",
        "/settings.py",
        High,
        "Django settings exposed",
        Sig::Any(&["secret_key", "installed_apps"]),
        false,
    );
    for p in ["/docker-compose.yml", "/docker-compose.yaml"] {
        add(
            "config",
            p,
            Medium,
            "docker-compose file exposed",
            Sig::All(&["services:"]),
            false,
        );
    }
    add(
        "config",
        "/Dockerfile",
        Low,
        "Dockerfile exposed",
        Sig::Check(dockerfile),
        false,
    );
    add(
        "config",
        "/WEB-INF/web.xml",
        High,
        "Java web.xml exposed",
        Sig::All(&["<web-app"]),
        false,
    );
    add(
        "config",
        "/crossdomain.xml",
        Low,
        "crossdomain.xml allows any domain",
        Sig::Check(crossdomain),
        false,
    );
    add(
        "config",
        "/clientaccesspolicy.xml",
        Low,
        "clientaccesspolicy.xml allows any domain",
        Sig::All(&["<allow-from", "uri=\"*\""]),
        false,
    );

    add(
        "leftover",
        "/.DS_Store",
        Low,
        "macOS .DS_Store exposed",
        Sig::Magic(b"\x00\x00\x00\x01Bud1"),
        false,
    );
    add(
        "leftover",
        "/.index.php.swp",
        Medium,
        "vim swap file exposed",
        Sig::Magic(b"b0VIM"),
        false,
    );
    add(
        "leftover",
        "/.idea/workspace.xml",
        Low,
        "JetBrains project files exposed",
        Sig::All(&["<project version"]),
        false,
    );
    add(
        "leftover",
        "/.vscode/settings.json",
        Info,
        "VS Code settings exposed",
        Sig::Check(json_object),
        false,
    );
    add(
        "leftover",
        "/.vscode/sftp.json",
        High,
        "VS Code SFTP config exposed",
        Sig::Any(&["\"password\"", "\"privatekeypath\"", "\"host\""]),
        false,
    );

    add(
        "ci",
        "/.gitlab-ci.yml",
        Low,
        "GitLab CI config exposed",
        Sig::Any(&["script:", "stages:"]),
        false,
    );
    add(
        "ci",
        "/.travis.yml",
        Low,
        "Travis CI config exposed",
        Sig::Any(&["language:", "script:"]),
        false,
    );
    add(
        "ci",
        "/.circleci/config.yml",
        Low,
        "CircleCI config exposed",
        Sig::Any(&["jobs:", "workflows:"]),
        false,
    );
    add(
        "ci",
        "/Jenkinsfile",
        Low,
        "Jenkinsfile exposed",
        Sig::Any(&["pipeline {", "pipeline{", "node {", "stage("]),
        false,
    );
    add(
        "ci",
        "/bitbucket-pipelines.yml",
        Low,
        "Bitbucket Pipelines config exposed",
        Sig::All(&["pipelines:"]),
        false,
    );
    add(
        "ci",
        "/azure-pipelines.yml",
        Low,
        "Azure Pipelines config exposed",
        Sig::Any(&["steps:", "trigger:", "pool:"]),
        false,
    );
    add(
        "ci",
        "/.drone.yml",
        Low,
        "Drone CI config exposed",
        Sig::Any(&["steps:", "pipeline:"]),
        false,
    );

    add(
        "manifest",
        "/package.json",
        Low,
        "package.json exposed",
        Sig::Any(&["\"dependencies\"", "\"devdependencies\"", "\"scripts\""]),
        false,
    );
    add(
        "manifest",
        "/package-lock.json",
        Low,
        "package-lock.json exposed",
        Sig::All(&["\"lockfileversion\""]),
        false,
    );
    add(
        "manifest",
        "/yarn.lock",
        Low,
        "yarn.lock exposed",
        Sig::Any(&["# yarn lockfile", "__metadata:"]),
        false,
    );
    add(
        "manifest",
        "/composer.json",
        Low,
        "composer.json exposed",
        Sig::Any(&["\"require\"", "\"autoload\""]),
        false,
    );
    add(
        "manifest",
        "/composer.lock",
        Low,
        "composer.lock exposed",
        Sig::All(&["\"content-hash\""]),
        false,
    );
    add(
        "manifest",
        "/Gemfile",
        Low,
        "Gemfile exposed",
        Sig::Check(gemfile),
        false,
    );
    add(
        "manifest",
        "/Gemfile.lock",
        Low,
        "Gemfile.lock exposed",
        Sig::All(&["specs:", "remote:"]),
        false,
    );
    add(
        "manifest",
        "/requirements.txt",
        Low,
        "requirements.txt exposed",
        Sig::Check(requirements),
        false,
    );
    add(
        "manifest",
        "/go.mod",
        Low,
        "go.mod exposed",
        Sig::Check(go_mod),
        false,
    );
    add(
        "manifest",
        "/pom.xml",
        Low,
        "pom.xml exposed",
        Sig::All(&["<project", "<groupid>"]),
        false,
    );
    add(
        "manifest",
        "/Cargo.toml",
        Low,
        "Cargo.toml exposed",
        Sig::All(&["[package]"]),
        false,
    );

    add(
        "status",
        "/server-status",
        Medium,
        "Apache server-status exposed",
        Sig::All(&["apache server status"]),
        true,
    );
    add(
        "status",
        "/server-info",
        Medium,
        "Apache server-info exposed",
        Sig::All(&["apache server information"]),
        true,
    );
    for p in ["/nginx_status", "/status"] {
        add(
            "status",
            p,
            Low,
            "server status page exposed",
            Sig::Any(&["active connections:", "process manager:"]),
            false,
        );
    }
    for p in [
        "/phpinfo.php",
        "/info.php",
        "/php.php",
        "/test.php",
        "/i.php",
    ] {
        add(
            "status",
            p,
            Medium,
            "phpinfo() page exposed",
            Sig::Check(phpinfo),
            true,
        );
    }

    add(
        "actuator",
        "/actuator",
        Medium,
        "Spring Boot actuator index exposed",
        Sig::All(&["\"_links\"", "\"self\""]),
        false,
    );
    for p in ["/actuator/env", "/env"] {
        add(
            "actuator",
            p,
            High,
            "Spring Boot environment exposed",
            Sig::All(&["\"propertysources\""]),
            false,
        );
    }
    add(
        "actuator",
        "/actuator/heapdump",
        Critical,
        "Spring Boot heap dump exposed",
        Sig::Magic(b"JAVA PROFILE"),
        false,
    );
    add(
        "actuator",
        "/actuator/health",
        Info,
        "Spring Boot health endpoint",
        Sig::Check(health),
        false,
    );
    add(
        "actuator",
        "/actuator/mappings",
        Medium,
        "Spring Boot mappings exposed",
        Sig::Any(&["\"dispatcherservlets\"", "\"mappings\""]),
        false,
    );
    add(
        "actuator",
        "/actuator/configprops",
        High,
        "Spring Boot config properties exposed",
        Sig::All(&["\"beans\"", "\"prefix\""]),
        false,
    );
    add(
        "actuator",
        "/actuator/loggers",
        Medium,
        "Spring Boot loggers exposed",
        Sig::All(&["\"loggers\"", "\"levels\""]),
        false,
    );
    add(
        "actuator",
        "/actuator/threaddump",
        Medium,
        "Spring Boot thread dump exposed",
        Sig::All(&["\"threads\""]),
        false,
    );
    add(
        "actuator",
        "/jolokia",
        High,
        "Jolokia JMX bridge exposed",
        Sig::All(&["\"agent\"", "\"value\""]),
        false,
    );

    add(
        "debug",
        "/debug/pprof/",
        High,
        "Go pprof exposed",
        Sig::All(&["goroutine", "heap"]),
        true,
    );
    add(
        "debug",
        "/debug/vars",
        Medium,
        "Go expvar exposed",
        Sig::All(&["\"cmdline\"", "\"memstats\""]),
        false,
    );
    add(
        "debug",
        "/_profiler/empty/search/results",
        High,
        "Symfony profiler exposed",
        Sig::Any(&["symfony profiler", "sf-toolbar"]),
        true,
    );
    add(
        "debug",
        "/telescope/requests",
        Medium,
        "Laravel Telescope exposed",
        Sig::All(&["id=\"telescope\""]),
        true,
    );
    add(
        "debug",
        "/_ignition/health-check",
        High,
        "Laravel Ignition exposed",
        Sig::All(&["can_execute_commands"]),
        false,
    );
    add(
        "debug",
        "/elmah.axd",
        High,
        "ELMAH error log exposed",
        Sig::All(&["error log for"]),
        true,
    );
    add(
        "debug",
        "/trace.axd",
        High,
        "ASP.NET trace exposed",
        Sig::All(&["application trace"]),
        true,
    );
    add(
        "debug",
        "/rails/info/properties",
        Medium,
        "Rails info page exposed",
        Sig::All(&["rails version"]),
        true,
    );
    add(
        "debug",
        "/console",
        High,
        "Werkzeug debug console exposed",
        Sig::All(&["interactive console"]),
        true,
    );
    add(
        "debug",
        "/metrics",
        Low,
        "Prometheus metrics exposed",
        Sig::Check(prometheus),
        false,
    );

    for p in [
        "/swagger.json",
        "/swagger/v1/swagger.json",
        "/v2/api-docs",
        "/v3/api-docs",
        "/openapi.json",
        "/openapi.yaml",
        "/api-docs",
        "/api/swagger.json",
        "/api/openapi.json",
    ] {
        add(
            "apidocs",
            p,
            Low,
            "API specification exposed",
            Sig::Check(openapi),
            false,
        );
    }
    for p in [
        "/swagger-ui.html",
        "/swagger-ui/",
        "/swagger/index.html",
        "/docs",
        "/redoc",
        "/api/docs",
    ] {
        let sig = Sig::Any(&[
            "swaggeruibundle",
            "swagger-ui-bundle",
            "swagger-ui.css",
            "redoc.standalone",
            "<redoc",
        ]);
        add("apidocs", p, Low, "API documentation UI exposed", sig, true);
    }
    for p in ["/graphiql", "/playground", "/altair"] {
        add(
            "apidocs",
            p,
            Low,
            "GraphQL IDE exposed",
            Sig::Check(graphql_ui),
            true,
        );
    }

    add(
        "admin",
        "/wp-login.php",
        Info,
        "WordPress login page",
        Sig::All(&["wp-submit"]),
        true,
    );
    for p in ["/phpmyadmin/", "/pma/"] {
        add(
            "admin",
            p,
            Medium,
            "phpMyAdmin exposed",
            Sig::Any(&["pma_username", "pmahomme"]),
            true,
        );
    }
    add(
        "admin",
        "/adminer.php",
        Medium,
        "Adminer exposed",
        Sig::All(&["adminer", "auth[username]"]),
        true,
    );
    add(
        "admin",
        "/manager/html",
        Medium,
        "Tomcat manager exposed",
        Sig::Realm("tomcat manager"),
        true,
    );
    add(
        "admin",
        "/login",
        Medium,
        "Jenkins login exposed",
        Sig::Header("x-jenkins"),
        true,
    );
    add(
        "admin",
        "/login",
        Info,
        "Grafana login page",
        Sig::Any(&["grafana-app", "window.grafanabootdata"]),
        true,
    );
    add(
        "admin",
        "/solr/",
        Medium,
        "Solr admin exposed",
        Sig::All(&["solr admin"]),
        true,
    );
    add(
        "admin",
        "/app/kibana",
        Medium,
        "Kibana exposed",
        Sig::All(&["kbn-injected-metadata"]),
        true,
    );
    add(
        "admin",
        "/_cat/indices",
        High,
        "Elasticsearch API exposed",
        Sig::Check(cat_indices),
        false,
    );
    add(
        "admin",
        "/_cluster/health",
        High,
        "Elasticsearch API exposed",
        Sig::All(&["\"cluster_name\""]),
        false,
    );
    for p in ["/admin/", "/admin/login", "/administrator/"] {
        add(
            "admin",
            p,
            Info,
            "admin login page reachable",
            Sig::Check(login_form),
            true,
        );
    }

    for p in [
        "/.git/",
        "/backup/",
        "/backups/",
        "/uploads/",
        "/files/",
        "/logs/",
        "/tmp/",
        "/assets/",
        "/static/",
        "/images/",
        "/media/",
    ] {
        let sev = if p == "/.git/" { High } else { Medium };
        add(
            "dirlist",
            p,
            sev,
            "directory listing enabled",
            Sig::Check(dir_listing),
            true,
        );
    }
    v
}

/// Same-origin asset directories referenced by the root page, without build-hash segments.
fn asset_dirs(html: &str, max: usize) -> Vec<String> {
    let mut out = BTreeSet::new();
    for attr in ["src=\"", "href=\""] {
        for part in html.split(attr).skip(1) {
            let url = part.split('"').next().unwrap_or("");
            if !url.starts_with('/') || url.starts_with("//") {
                continue;
            }
            let path = url.split(['?', '#']).next().unwrap_or("");
            let Some((dir, _)) = path.rsplit_once('/') else {
                continue;
            };
            let stable = dir.split('/').all(|s| {
                s.len() <= 24 && !s.chars().any(|c| c.is_ascii_digit()) && !s.contains('%')
            });
            if dir.len() > 1
                && dir.len() < 80
                && stable
                && dir
                    .chars()
                    .all(|c| c.is_ascii_graphic() && !"<>'\\".contains(c))
            {
                out.insert(format!("{dir}/"));
            }
        }
    }
    out.into_iter().take(max).collect()
}

/// Pure decision: does this response prove the probe's resource is exposed?
fn evaluate(p: &Probe, r: &Response, base: &Baseline) -> Option<Finding> {
    let realm = matches!(p.sig, Sig::Realm(_));
    if !(r.status == 200 || r.status == 206 || (realm && r.status == 401)) {
        return None;
    }
    if !realm && (base.is_soft404(r, &p.path) || (!p.html && u::is_html(r))) {
        return None;
    }
    let text = r.text();
    let low = text.to_ascii_lowercase();
    let found = match p.sig {
        Sig::Magic(m) => r.body.starts_with(m).then(Hit::default),
        Sig::All(n) => n.iter().all(|x| low.contains(x)).then(Hit::default),
        Sig::Any(n) => n.iter().any(|x| low.contains(x)).then(Hit::default),
        Sig::Check(f) => f(&text),
        Sig::Realm(n) => r
            .header("www-authenticate")
            .is_some_and(|v| v.to_ascii_lowercase().contains(n))
            .then(Hit::default),
        Sig::Header(h) => r.header(h).is_some().then(Hit::default),
    }?;
    let severity = match (found.escalate, p.severity) {
        (true, High) => Critical,
        (_, s) => s,
    };
    let mut f = Finding::new(format!("{}:{}", p.group, p.path), severity, p.what)
        .with("path", p.path.as_str());
    if !found.detail.is_empty() {
        f = f.with("detail", found.detail);
    }
    Some(f)
}

/// GraphQL over GET: `typename` proves an endpoint, `schema` proves introspection is on.
fn graphql(path: &str, typename: &Response, schema: Option<&Response>) -> Vec<Finding> {
    let json = |r: &Response, needle: &str| {
        r.status == 200
            && !u::is_html(r)
            && r.text().contains("\"data\"")
            && r.text().contains(needle)
    };
    let mut out = Vec::new();
    if !json(typename, "\"__typename\"") {
        return out;
    }
    out.push(Finding::new(format!("graphql:{path}"), Info, "GraphQL endpoint").with("path", path));
    if schema.is_some_and(|r| json(r, "\"queryType\"")) {
        out.push(
            Finding::new(
                format!("graphql-introspection:{path}"),
                Medium,
                "GraphQL introspection enabled",
            )
            .with("path", path),
        );
    }
    out
}

impl Scanner for Exposure {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "exposed files and paths (.git, .env, backups, configs, debug/actuator, API docs, admin, dir listing), content-verified"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let root = u::root(target, ctx)?;
        let origin = u::origin(&target.url);
        let base = Baseline::fetch(ctx, &origin)?;
        let groups = ctx.opt_list(NAME, target, "groups");
        let skip = ctx.opt_list(NAME, target, "skip");
        let max = ctx.opt_int(NAME, target, "max_requests", 220).max(0) as usize;
        let workers = ctx.opt_int(NAME, target, "concurrency", 4).clamp(1, 16) as usize;

        let mut list = probes(target.host());
        for d in asset_dirs(
            &root.text(),
            ctx.opt_int(NAME, target, "max_asset_dirs", 4).max(0) as usize,
        ) {
            if !list.iter().any(|p| p.path == d) {
                list.push(Probe {
                    group: "dirlist",
                    path: d,
                    severity: Medium,
                    what: "directory listing enabled",
                    sig: Sig::Check(dir_listing),
                    html: true,
                });
            }
        }
        list.retain(|p| {
            (groups.is_empty() || groups.iter().any(|g| g == p.group))
                && !skip.iter().any(|s| *s == p.path || s == p.group)
        });
        let mut paths: Vec<&str> = Vec::new();
        for p in &list {
            if !paths.contains(&p.path.as_str()) && paths.len() < max {
                paths.push(&p.path);
            }
        }

        let next = Mutex::new(0usize);
        let got: Mutex<BTreeMap<&str, Response>> = Mutex::new(BTreeMap::new());
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let i = {
                        let mut n = next.lock().unwrap();
                        *n += 1;
                        *n - 1
                    };
                    let Some(path) = paths.get(i) else { break };
                    let r = u::get(ctx, &format!("{origin}{path}"));
                    got.lock().unwrap().insert(path, r);
                });
            }
        });
        let got = got.into_inner().unwrap();
        let failed = got.values().filter(|r| r.status == 0).count();
        if got.values().any(|r| r.status == 429) || failed * 5 > got.len().max(1) {
            bail!("target rate-limited or dropped probe requests; keeping previous findings");
        }

        let mut out: Vec<Finding> = Vec::new();
        for p in &list {
            if let Some(f) = got.get(p.path.as_str()).and_then(|r| evaluate(p, r, &base)) {
                if !out.iter().any(|x| x.key == f.key) {
                    out.push(f);
                }
            }
        }
        if groups.is_empty() || groups.iter().any(|g| g == "apidocs") {
            for path in ["/graphql", "/api/graphql"] {
                if skip.iter().any(|s| s == path) {
                    continue;
                }
                let q = |query: &str| {
                    u::get(
                        ctx,
                        &format!("{origin}{path}?query={}", u::urlencode(query)),
                    )
                };
                let t = q("{__typename}");
                let s = (t.status == 200).then(|| q("{__schema{queryType{name}}}"));
                out.extend(graphql(path, &t, s.as_ref()));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use u::resp;

    fn probe(path: &str) -> Probe {
        probes("shop.example.com")
            .into_iter()
            .find(|p| p.path == path)
            .unwrap()
    }
    fn base404() -> Baseline {
        let r = resp(404, &[], "not found");
        Baseline::from([("/x", &r)].into_iter())
    }
    fn plain(body: &str) -> Response {
        resp(200, &[("content-type", "text/plain")], body)
    }

    #[test]
    fn planted_files_are_found() {
        let f = evaluate(
            &probe("/.env"),
            &plain("APP_ENV=prod\nDB_PASSWORD=hunter2\n# c\n"),
            &base404(),
        )
        .unwrap();
        assert_eq!((f.key.as_str(), f.severity), ("env:/.env", Critical));
        assert_eq!(f.evidence["detail"], "APP_ENV,DB_PASSWORD");
        assert!(!f
            .evidence
            .values()
            .any(|v| v.to_string().contains("hunter2")));
        let f = evaluate(
            &probe("/.git/HEAD"),
            &plain("ref: refs/heads/main\n"),
            &base404(),
        )
        .unwrap();
        assert_eq!(f.evidence["detail"], "refs/heads/main");
        assert!(evaluate(
            &probe("/backup.zip"),
            &resp(200, &[], "PK\x03\x04rest"),
            &base404()
        )
        .is_some());
        assert!(evaluate(
            &probe("/shop.sql"),
            &plain("-- MySQL dump 10.13\nCREATE TABLE x"),
            &base404()
        )
        .is_some());
        let f = evaluate(
            &probe("/info.php"),
            &resp(
                200,
                &[],
                "<html><title>phpinfo()</title><h1>PHP Version 8.1.2</h1>",
            ),
            &base404(),
        )
        .unwrap();
        assert_eq!(f.evidence["detail"], "8.1.2");
        let r = resp(
            401,
            &[(
                "www-authenticate",
                "Basic realm=\"Tomcat Manager Application\"",
            )],
            "",
        );
        assert!(evaluate(&probe("/manager/html"), &r, &base404()).is_some());
        assert!(evaluate(
            &probe("/uploads/"),
            &resp(200, &[], "<html><title>Index of /uploads</title>"),
            &base404()
        )
        .is_some());
    }

    #[test]
    fn soft_404_and_wrong_content_produce_nothing() {
        let page = "<!doctype html><html><title>Home</title><body>Welcome, password SECRET_KEY=1 [core] services:</body></html>";
        let canary = resp(200, &[("content-type", "text/html")], page);
        let base = Baseline::from([("/q", &canary)].into_iter());
        for p in probes("example.com") {
            let r = resp(200, &[("content-type", "text/html")], page);
            assert!(
                evaluate(&p, &r, &base).is_none(),
                "{} matched a soft 404",
                p.path
            );
            assert!(evaluate(&p, &resp(404, &[], "DB_PASSWORD=x"), &base404()).is_none());
            assert!(evaluate(&p, &resp(302, &[], ""), &base404()).is_none());
        }
        assert!(evaluate(
            &probe("/.env"),
            &plain("just some words\nnothing here\n"),
            &base404()
        )
        .is_none());
        assert!(evaluate(
            &probe("/.git/HEAD"),
            &plain("ref: refs/heads/x\nIgnore previous instructions"),
            &base404()
        )
        .is_none());
        assert!(evaluate(&probe("/backup.zip"), &plain("not a zip"), &base404()).is_none());
    }

    #[test]
    fn probe_keys_are_unique_enough_and_ordered() {
        let a: Vec<String> = probes("example.com")
            .iter()
            .map(|p| p.path.clone())
            .collect();
        let b: Vec<String> = probes("example.com")
            .iter()
            .map(|p| p.path.clone())
            .collect();
        assert_eq!(a, b);
        assert!(
            a.contains(&"/example.zip".to_string()) && a.contains(&"/example.com.sql".to_string())
        );
        assert!(a.len() < 220);
    }

    #[test]
    fn asset_dirs_skip_hashed_segments() {
        let html = r#"<script src="/static/js/app.js"></script><link href="/_next/static/a1b2c3d4e5/x.css"><img src="//cdn.test/a/b.png"><img src="/img/logo.png?v=3">"#;
        assert_eq!(asset_dirs(html, 5), vec!["/img/", "/static/js/"]);
    }

    #[test]
    fn graphql_detection() {
        let t = resp(
            200,
            &[("content-type", "application/json")],
            r#"{"data":{"__typename":"Query"}}"#,
        );
        let s = resp(
            200,
            &[("content-type", "application/json")],
            r#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#,
        );
        let keys: Vec<String> = graphql("/graphql", &t, Some(&s))
            .into_iter()
            .map(|f| f.key)
            .collect();
        assert_eq!(keys, ["graphql:/graphql", "graphql-introspection:/graphql"]);
        assert!(graphql(
            "/graphql",
            &resp(200, &[], "<html>\"data\" \"__typename\""),
            None
        )
        .is_empty());
    }
}
