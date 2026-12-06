//! Shared helpers for the domain-level scanners (rdap, ct, lookalike, blocklist):
//! registrable-domain guess, untrusted-text cleanup, date arithmetic and a minimal DNS stub client.
use super::Context;
use crate::config::Target;
use anyhow::{anyhow, bail, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const MX: u16 = 15;
pub const AAAA: u16 = 28;
pub const CAA: u16 = 257;

pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;

/// Second-level labels that act as public suffixes under two-letter ccTLDs (co.uk, com.au, ...).
const SLD: &[&str] = &[
    "ac", "co", "com", "edu", "go", "gob", "gov", "mil", "ne", "net", "nom", "or", "org",
];
/// Shared-hosting suffixes: each customer label under them is its own "domain".
const SHARED: &[&str] = &[
    "amazonaws.com",
    "azurewebsites.net",
    "cloudfront.net",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "netlify.app",
    "onrender.com",
    "pages.dev",
    "vercel.app",
    "web.app",
    "workers.dev",
];

/// Best-effort registrable domain of a host; `None` for IPs and single-label names.
/// No public-suffix list is bundled: set the scanner's `domain` option when the guess is wrong.
pub fn registrable(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() || !valid_name(&host) {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n < 2 {
        return None;
    }
    let mut keep = 2;
    if n >= 3 && labels[n - 1].len() == 2 && SLD.contains(&labels[n - 2]) {
        keep = 3;
    }
    for s in SHARED {
        let depth = s.split('.').count();
        if n > depth && host.ends_with(&format!(".{s}")) {
            keep = depth + 1;
        }
    }
    Some(labels[n - keep..].join("."))
}

/// The domain a scanner works on: its `domain` option, else the target's registrable domain.
pub fn domain_for(ctx: &Context, scanner: &str, target: &Target) -> Option<String> {
    let o = ctx
        .opt_str(scanner, target, "domain", "")
        .to_ascii_lowercase();
    if valid_name(&o) && o.contains('.') {
        return Some(o);
    }
    registrable(target.host())
}

/// True for a plain LDH hostname (wildcard label allowed), so it is safe to copy into evidence.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            l == "*"
                || (!l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        })
}

/// Third-party text for evidence: one line, no control characters, truncated.
pub fn clean(s: &str, max: usize) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max {
        let mut t: String = flat.chars().take(max).collect();
        t.push('…');
        t
    } else {
        flat
    }
}

/// Days since 1970-01-01 for the date part of an RFC 3339 timestamp (`2027-08-13T04:00:00Z`).
pub fn parse_day(ts: &str) -> Option<i64> {
    let d = ts.get(..10)?;
    let mut p = d.split('-');
    let (y, m, day): (i64, i64, i64) = (
        p.next()?.parse().ok()?,
        p.next()?.parse().ok()?,
        p.next()?.parse().ok()?,
    );
    if d.len() != 10 || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

pub fn today() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 / 86400)
        .unwrap_or(0)
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Answer {
    pub rcode: u8,
    /// (type, presentation form): lower-cased names without trailing dot, `pref host` for MX,
    /// `tag value` for CAA.
    pub records: Vec<(u16, String)>,
}

impl Answer {
    pub fn of(&self, rtype: u16) -> Vec<&str> {
        self.records
            .iter()
            .filter(|r| r.0 == rtype)
            .map(|r| r.1.as_str())
            .collect()
    }
}

pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, one question
    for l in name.trim_end_matches('.').split('.') {
        if l.is_empty() || l.len() > 63 {
            bail!("bad DNS name {name:?}");
        }
        m.push(l.len() as u8);
        m.extend_from_slice(l.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    Ok(m)
}

fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(pos).ok_or_else(|| anyhow!("truncated name"))? as usize;
        if len == 0 {
            return Ok((out.to_ascii_lowercase(), end.unwrap_or(pos + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(pos + 1).ok_or_else(|| anyhow!("truncated name"))? as usize;
            end.get_or_insert(pos + 2);
            pos = (len & 0x3f) << 8 | lo;
            continue;
        }
        let label = msg
            .get(pos + 1..pos + 1 + len)
            .ok_or_else(|| anyhow!("truncated name"))?;
        if !out.is_empty() {
            out.push('.');
        }
        out.extend(label.iter().map(|b| match b {
            b'.' | b' ' | 0..=31 | 127.. => '?',
            _ => *b as char,
        }));
        pos += 1 + len;
    }
    bail!("name compression loop")
}

/// Parse a response; returns (id, truncated, answer). Only answer-section records are kept.
pub fn parse(msg: &[u8]) -> Result<(u16, bool, Answer)> {
    let u16at = |p: usize| -> Result<u16> {
        msg.get(p..p + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .ok_or_else(|| anyhow!("truncated DNS message"))
    };
    let (id, flags, qd, an) = (u16at(0)?, u16at(2)?, u16at(4)?, u16at(6)?);
    if flags & 0x8000 == 0 {
        bail!("not a DNS response");
    }
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(msg, pos)?.1 + 4;
    }
    let mut ans = Answer {
        rcode: (flags & 0xf) as u8,
        records: Vec::new(),
    };
    for _ in 0..an {
        pos = read_name(msg, pos)?.1;
        let (rtype, len) = (u16at(pos)?, u16at(pos + 8)? as usize);
        let start = pos + 10;
        let rd = msg
            .get(start..start + len)
            .ok_or_else(|| anyhow!("truncated DNS record"))?;
        pos = start + len;
        let text = match rtype {
            A if len == 4 => IpAddr::from(<[u8; 4]>::try_from(rd)?).to_string(),
            AAAA if len == 16 => IpAddr::from(<[u8; 16]>::try_from(rd)?).to_string(),
            NS | 5 => read_name(msg, start)?.0,
            MX if len > 2 => format!(
                "{} {}",
                u16::from_be_bytes([rd[0], rd[1]]),
                read_name(msg, start + 2)?.0
            ),
            CAA if len > 2 && rd.len() >= 2 + rd[1] as usize => {
                let (tag, val) = rd[2..].split_at(rd[1] as usize);
                format!(
                    "{} {}",
                    String::from_utf8_lossy(tag).to_ascii_lowercase(),
                    String::from_utf8_lossy(val)
                )
            }
            _ => continue,
        };
        ans.records.push((rtype, text));
    }
    Ok((id, flags & 0x0200 != 0, ans))
}

static NEXT_ID: AtomicU16 = AtomicU16::new(0);

fn exchange(server: SocketAddr, name: &str, qtype: u16, timeout: Duration) -> Result<Answer> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0);
    let id = seed ^ NEXT_ID.fetch_add(40503, Ordering::Relaxed);
    let q = build_query(id, name, qtype)?;
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.connect(server)?;
    sock.send(&q)?;
    let mut buf = [0u8; 4096];
    let (rid, truncated, ans) = loop {
        let n = sock.recv(&mut buf)?;
        match parse(&buf[..n]) {
            Ok(r) if r.0 == id => break r,
            _ => continue, // stray or malformed datagram: keep waiting until the timeout
        }
    };
    if !truncated {
        return Ok(ans);
    }
    let mut tcp = TcpStream::connect_timeout(&server, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.write_all(&(q.len() as u16).to_be_bytes())?;
    tcp.write_all(&q)?;
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len)?;
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut msg)?;
    let (tid, _, ans) = parse(&msg)?;
    if tid != rid {
        bail!("DNS id mismatch over TCP");
    }
    Ok(ans)
}

pub struct Resolver {
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
}

pub fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

impl Resolver {
    /// The scanner's `resolvers` option, else /etc/resolv.conf, else public resolvers.
    pub fn for_scanner(ctx: &Context, scanner: &str, target: &Target) -> Resolver {
        let mut servers: Vec<SocketAddr> = ctx
            .opt_list(scanner, target, "resolvers")
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, 53))
            .collect();
        if servers.is_empty() {
            servers = std::fs::read_to_string("/etc/resolv.conf")
                .map(|t| parse_resolv_conf(&t))
                .unwrap_or_default();
        }
        if servers.is_empty() {
            servers = Resolver::public(&["1.1.1.1", "8.8.8.8"], 0).servers;
        }
        servers.truncate(3);
        Resolver {
            servers,
            timeout: Duration::from_secs(ctx.config.timeout_secs.clamp(1, 4)),
        }
    }

    pub fn public(ips: &[&str], timeout_secs: u64) -> Resolver {
        Resolver {
            servers: ips
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, 53))
                .collect(),
            timeout: Duration::from_secs(timeout_secs.clamp(1, 4)),
        }
    }

    /// Two rounds over every server. NOERROR/NXDOMAIN return at once; SERVFAIL is returned only
    /// when no server did better; `Err` means no usable response at all (resolver outage).
    pub fn lookup(&self, name: &str, qtype: u16) -> Result<Answer> {
        self.lookup_rounds(name, qtype, 2)
    }

    pub fn lookup_rounds(&self, name: &str, qtype: u16, rounds: usize) -> Result<Answer> {
        let mut servfail = None;
        let mut last = anyhow!("no DNS resolver configured");
        for _ in 0..rounds {
            for s in &self.servers {
                match exchange(*s, name, qtype, self.timeout) {
                    Ok(a) if a.rcode == NOERROR || a.rcode == NXDOMAIN => return Ok(a),
                    Ok(a) if a.rcode == SERVFAIL => servfail = Some(a),
                    Ok(a) => last = anyhow!("resolver {s} answered rcode {}", a.rcode),
                    Err(e) => last = anyhow!("resolver {s}: {e}"),
                }
            }
        }
        servfail.ok_or(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_guess() {
        for (host, want) in [
            ("www.example.com", Some("example.com")),
            ("a.b.example.co.uk", Some("example.co.uk")),
            ("example.com.au", Some("example.com.au")),
            ("me.github.io", Some("me.github.io")),
            ("x.me.github.io", Some("me.github.io")),
            ("go.dev", Some("go.dev")),
            ("192.0.2.1", None),
            ("localhost", None),
            ("bad host.com", None),
        ] {
            assert_eq!(registrable(host).as_deref(), want, "{host}");
        }
    }

    #[test]
    fn clean_flattens_and_truncates() {
        assert_eq!(clean("a\n b\u{7}\tc", 80), "a b c");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert!(valid_name("*.a-b.example") && !valid_name("a b.example") && !valid_name("a..b"));
    }

    #[test]
    fn day_arithmetic() {
        assert_eq!(parse_day("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_day("2000-03-01"), Some(11017));
        assert_eq!(parse_day("2027-08-13T04:00:00Z"), Some(21043));
        assert_eq!(parse_day("2027-13-01"), None);
        assert_eq!(parse_day("soon"), None);
    }

    #[test]
    fn dns_wire_roundtrip() {
        let q = build_query(7, "example.com", MX).unwrap();
        assert_eq!(q.len(), 12 + 13 + 4);
        assert!(build_query(1, "a..b", A).is_err());
        // Response: question example.com MX, answers: MX 10 mail.<ptr>, A 192.0.2.1, CAA issue.
        let mut m = q.clone();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 3;
        let ptr = [0xc0, 12];
        m.extend_from_slice(&ptr);
        m.extend_from_slice(&[0, 15, 0, 1, 0, 0, 0, 60, 0, 9, 0, 10, 4]);
        m.extend_from_slice(b"MAIL");
        m.extend_from_slice(&ptr);
        m.extend_from_slice(&ptr);
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        m.extend_from_slice(&ptr);
        m.extend_from_slice(&[1, 1, 0, 1, 0, 0, 0, 60, 0, 22, 0, 5]);
        m.extend_from_slice(b"issueletsencrypt.org");
        let (id, tc, a) = parse(&m).unwrap();
        assert_eq!((id, tc, a.rcode), (7, false, NOERROR));
        assert_eq!(a.of(MX), ["10 mail.example.com"]);
        assert_eq!(a.of(A), ["192.0.2.1"]);
        assert_eq!(a.of(CAA), ["issue letsencrypt.org"]);
        assert!(parse(&m[..m.len() - 3]).is_err());
        let mut nx = q;
        nx[2] = 0x81;
        nx[3] = 0x83;
        assert_eq!(parse(&nx).unwrap().2.rcode, NXDOMAIN);
    }

    #[test]
    fn resolv_conf() {
        let s = parse_resolv_conf("# x\nnameserver 127.0.0.53\noptions edns0\nnameserver ::1\n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].to_string(), "127.0.0.53:53");
    }
}
