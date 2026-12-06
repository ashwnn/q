//! Short TCP connect check for services that should not face the internet.
use super::expo_util as u;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::{anyhow, Result};
use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;
use Severity::{High, Info, Low, Medium};

pub struct Ports;

const NAME: &str = "ports";

/// (port, service, severity when reachable).
const DEFAULT: &[(u16, &str, Severity)] = &[
    (21, "ftp", Medium),
    (22, "ssh", Info),
    (23, "telnet", High),
    (25, "smtp", Info),
    (445, "smb", High),
    (1433, "mssql", High),
    (2375, "docker-api", High),
    (3000, "dev-http", Low),
    (3306, "mysql", High),
    (3389, "rdp", High),
    (5432, "postgres", High),
    (5601, "kibana", Medium),
    (5900, "vnc", High),
    (6379, "redis", High),
    (8000, "alt-http", Low),
    (8080, "alt-http", Low),
    (8443, "alt-https", Low),
    (8888, "alt-http", Low),
    (9000, "alt-http", Low),
    (9200, "elasticsearch", High),
    (11211, "memcached", High),
    (27017, "mongodb", High),
];

fn service(port: u16) -> (&'static str, Severity) {
    DEFAULT
        .iter()
        .find(|(p, _, _)| *p == port)
        .map_or(("unknown", Low), |(_, s, sev)| (*s, *sev))
}

/// Ports to try: configured list or the default, minus the ports the target is served on.
fn plan(configured: &[String], target_port: u16, max: usize) -> Vec<u16> {
    let all: BTreeSet<u16> = if configured.is_empty() {
        DEFAULT.iter().map(|(p, _, _)| *p).collect()
    } else {
        configured
            .iter()
            .filter_map(|s| s.trim().parse().ok())
            .collect()
    };
    all.into_iter()
        .filter(|p| *p != 0 && ![80, 443, target_port].contains(p))
        .take(max)
        .collect()
}

fn analyze(open: &BTreeSet<u16>) -> Vec<Finding> {
    open.iter()
        .map(|port| {
            let (svc, severity) = service(*port);
            Finding::new(
                format!("open:{port}"),
                severity,
                format!("port {port} ({svc}) reachable"),
            )
            .with("port", *port)
            .with("service", svc)
        })
        .collect()
}

fn is_open(addr: &SocketAddr, timeout: Duration) -> bool {
    // A second attempt after a timeout keeps a slow-but-open port from flapping.
    for _ in 0..2 {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return false,
            Err(_) => {}
        }
    }
    false
}

impl Scanner for Ports {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "TCP connect check of a short configurable port list (databases, remote admin, alt HTTP)"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let host = target.host();
        let max = ctx.opt_int(NAME, target, "max_ports", 40).clamp(0, 100) as usize;
        let ports = plan(
            &ctx.opt_list(NAME, target, "ports"),
            u::port_of(&target.url),
            max,
        );
        let timeout = Duration::from_millis(
            ctx.opt_int(NAME, target, "timeout_ms", 2000)
                .clamp(200, 10_000) as u64,
        );
        let ip = (host, 0)
            .to_socket_addrs()
            .map_err(|e| anyhow!("cannot resolve host: {}", u::clean(&e.to_string(), 80)))?
            .min()
            .ok_or_else(|| anyhow!("host has no address"))?
            .ip();
        let next = Mutex::new(0usize);
        let open = Mutex::new(BTreeSet::new());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| loop {
                    let i = {
                        let mut n = next.lock().unwrap();
                        *n += 1;
                        *n - 1
                    };
                    let Some(port) = ports.get(i) else { break };
                    if is_open(&SocketAddr::new(ip, *port), timeout) {
                        open.lock().unwrap().insert(*port);
                    }
                });
            }
        });
        Ok(analyze(&open.into_inner().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_is_sorted_bounded_and_skips_web_ports() {
        let p = plan(&[], 8080, 100);
        assert!(p.windows(2).all(|w| w[0] < w[1]));
        assert!(!p.contains(&8080) && p.contains(&6379) && p.len() == DEFAULT.len() - 1);
        let cfg: Vec<String> = ["443", "9200", "22", "x", "22"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(plan(&cfg, 443, 100), [22, 9200]);
        assert_eq!(plan(&[], 443, 3).len(), 3);
    }

    #[test]
    fn findings_per_open_port() {
        let out = analyze(&[6379, 22, 4444].into_iter().collect());
        let got: Vec<(&str, Severity)> = out.iter().map(|f| (f.key.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            [("open:22", Info), ("open:4444", Low), ("open:6379", High)]
        );
        assert!(analyze(&BTreeSet::new()).is_empty());
    }
}
