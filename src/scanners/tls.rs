//! TLS review: certificate validity (bucketed expiry, hostname, chain), protocol versions and
//! weak cipher classes the server accepts, HTTP->HTTPS redirect and HSTS preload eligibility.
//!
//! Needs two things the core does not offer, both kept in this file: a rustls handshake whose
//! verifier records the verdict instead of aborting (so an invalid chain can still be read), and a
//! crypto-free raw ClientHello probe (rustls refuses to speak SSLv3/TLS1.0/1.1 or weak ciphers).
use super::expo_util as u;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::{anyhow, bail, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Tls;

const NAME: &str = "tls";

// ---------------------------------------------------------------- raw ClientHello probe

const GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0100];
const SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203,
];
const TLS13: &[u16] = &[0x1301, 0x1302, 0x1303];
const MODERN: &[u16] = &[
    0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0xC009, 0xC00A, 0x009C, 0x009D,
    0x002F, 0x0035, 0x000A, 0x0005,
];

/// (class, suites offered alone in a TLS 1.2 hello, severity, title).
const WEAK: &[(&str, &[u16], Severity, &str)] = &[
    (
        "null",
        &[0x0001, 0x0002, 0x003B],
        Severity::High,
        "server accepts NULL (unencrypted) cipher suites",
    ),
    (
        "export",
        &[0x0003, 0x0006, 0x0008, 0x0014],
        Severity::High,
        "server accepts EXPORT-grade cipher suites",
    ),
    (
        "anon",
        &[0x0018, 0x001B, 0x0034, 0x003A, 0xC018, 0xC019],
        Severity::High,
        "server accepts anonymous (unauthenticated) cipher suites",
    ),
    (
        "rc4",
        &[0x0005, 0x0004, 0xC011, 0xC007],
        Severity::Medium,
        "server accepts RC4 cipher suites",
    ),
    (
        "des",
        &[0x0009, 0x0015],
        Severity::Medium,
        "server accepts single-DES cipher suites",
    ),
    (
        "3des",
        &[0x000A, 0x0016, 0xC012, 0xC008],
        Severity::Low,
        "server accepts 3DES cipher suites",
    ),
    (
        "rsa-kx",
        &[0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D],
        Severity::Info,
        "server accepts RSA key exchange (no forward secrecy)",
    ),
];

const VERSIONS: &[(&str, u16)] = &[
    ("sslv3", 0x0300),
    ("tls1.0", 0x0301),
    ("tls1.1", 0x0302),
    ("tls1.2", 0x0303),
    ("tls1.3", 0x0304),
];

#[derive(Debug, Clone, Copy, PartialEq)]
enum Outcome {
    /// Server answered with a ServerHello for exactly the offered version.
    Accept(u16),
    /// Alert, close, or a ServerHello for a different version.
    Reject,
}

fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut v = kind.to_be_bytes().to_vec();
    v.extend((body.len() as u16).to_be_bytes());
    v.extend(body);
    v
}

fn u16s(list: &[u16]) -> Vec<u8> {
    let mut v = ((list.len() * 2) as u16).to_be_bytes().to_vec();
    v.extend(list.iter().flat_map(|x| x.to_be_bytes()));
    v
}

/// A ClientHello record offering exactly `version` and `suites`. No key material is real:
/// the probe only reads the ServerHello and then closes.
fn client_hello(host: &str, version: u16, suites: &[u16]) -> Vec<u8> {
    let tls13 = version == 0x0304;
    let mut e = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
        let h = host.as_bytes();
        let mut sni = ((h.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend((h.len() as u16).to_be_bytes());
        sni.extend(h);
        e.extend(ext(0, &sni));
    }
    e.extend(ext(0x000a, &u16s(GROUPS)));
    e.extend(ext(0x000b, &[1, 0]));
    e.extend(ext(0x000d, &u16s(SIGALGS)));
    if tls13 {
        e.extend(ext(0x002b, &[2, 3, 4]));
        let mut share = vec![0x00, 0x1d, 0x00, 0x20];
        share.extend([0x71; 32]);
        let mut ks = (share.len() as u16).to_be_bytes().to_vec();
        ks.extend(share);
        e.extend(ext(0x0033, &ks));
    }
    let mut cs: Vec<u16> = suites.to_vec();
    if !tls13 {
        cs.push(0x00ff);
    }
    let mut body = (if tls13 { 0x0303 } else { version })
        .to_be_bytes()
        .to_vec();
    body.extend([0x71; 32]);
    if tls13 {
        body.push(32);
        body.extend([0x71; 32]);
    } else {
        body.push(0);
    }
    body.extend(u16s(&cs));
    body.extend([1, 0]);
    body.extend((e.len() as u16).to_be_bytes());
    body.extend(e);
    let mut hs = vec![1];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16];
    rec.extend(version.min(0x0301).to_be_bytes());
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// Verdict from the first record the server sent back (`kind` is the record type).
fn parse_reply(kind: u8, b: &[u8], offered: u16) -> Outcome {
    let rd16 = |p: usize| b.get(p..p + 2).map(|x| u16::from_be_bytes([x[0], x[1]]));
    if kind != 22 || b.first() != Some(&2) {
        return Outcome::Reject;
    }
    let Some(mut version) = rd16(4) else {
        return Outcome::Reject;
    };
    let Some(sid_len) = b.get(38) else {
        return Outcome::Reject;
    };
    let mut p = 39 + *sid_len as usize;
    let Some(suite) = rd16(p) else {
        return Outcome::Reject;
    };
    p += 3;
    if let Some(len) = rd16(p) {
        let end = (p + 2 + len as usize).min(b.len());
        p += 2;
        while p + 4 <= end {
            let (Some(t), Some(l)) = (rd16(p), rd16(p + 2)) else {
                break;
            };
            if t == 0x002b {
                version = rd16(p + 4).unwrap_or(version);
            }
            p += 4 + l as usize;
        }
    }
    if version == offered {
        Outcome::Accept(suite)
    } else {
        Outcome::Reject
    }
}

/// `Err` only when the TCP connection itself cannot be made (verdict unknown).
fn probe(
    addr: &SocketAddr,
    host: &str,
    version: u16,
    suites: &[u16],
    timeout: Duration,
) -> Result<Outcome> {
    let mut sock = (0..2)
        .find_map(|_| TcpStream::connect_timeout(addr, timeout).ok())
        .ok_or_else(|| anyhow!("TLS port unreachable"))?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    if sock
        .write_all(&client_hello(host, version, suites))
        .is_err()
    {
        return Ok(Outcome::Reject);
    }
    let mut head = [0u8; 5];
    if sock.read_exact(&mut head).is_err() {
        return Ok(Outcome::Reject);
    }
    let len = u16::from_be_bytes([head[3], head[4]]) as usize;
    let mut body = vec![0u8; len.min(16_640)];
    if sock.read_exact(&mut body).is_err() {
        return Ok(Outcome::Reject);
    }
    Ok(parse_reply(head[0], &body, version))
}

fn analyze_protocols(results: &[(&str, Outcome)]) -> Vec<Finding> {
    let accepted = |name: &str| {
        results
            .iter()
            .any(|(n, o)| *n == name && matches!(o, Outcome::Accept(_)))
    };
    let known = |name: &str| results.iter().any(|(n, _)| *n == name);
    let mut out = Vec::new();
    for (name, severity, title) in [
        ("sslv3", Severity::High, "server accepts SSLv3"),
        ("tls1.0", Severity::Medium, "server accepts TLS 1.0"),
        ("tls1.1", Severity::Low, "server accepts TLS 1.1"),
    ] {
        if accepted(name) {
            out.push(Finding::new(format!("protocol:{name}"), severity, title));
        }
    }
    if known("tls1.3") && !accepted("tls1.3") {
        out.push(Finding::new(
            "protocol-missing:tls1.3",
            Severity::Info,
            "server does not offer TLS 1.3",
        ));
    }
    if known("tls1.2") && known("tls1.3") && !accepted("tls1.2") && !accepted("tls1.3") {
        out.push(Finding::new(
            "protocol-missing:modern",
            Severity::High,
            "server offers neither TLS 1.2 nor TLS 1.3",
        ));
    }
    out
}

fn analyze_ciphers(results: &[(&str, Outcome)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (class, _, severity, title) in WEAK {
        if let Some((_, Outcome::Accept(suite))) = results.iter().find(|(n, _)| n == class) {
            out.push(
                Finding::new(format!("cipher:{class}"), *severity, *title)
                    .with("suite", format!("0x{suite:04x}")),
            );
        }
    }
    out
}

// ---------------------------------------------------------------- certificate (minimal DER)

#[derive(Debug, Default, PartialEq)]
struct CertInfo {
    not_before: i64,
    not_after: i64,
    self_signed: bool,
    issuer: String,
    weak_signature: Option<&'static str>,
    rsa_bits: Option<usize>,
}

/// One DER element: (tag, content, rest after it).
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, first) = (*d.first()?, *d.get(1)? as usize);
    let (len, start) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let len = d
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |a, b| (a << 8) | *b as usize);
        (len, 2 + n)
    };
    let end = start.checked_add(len)?;
    Some((tag, d.get(start..end)?, &d[end..]))
}

fn der_time(tag: u8, b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?;
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (year, o) = match tag {
        0x17 => {
            let y = n(0..2)?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, 2)
        }
        0x18 => (n(0..4)?, 4),
        _ => return None,
    };
    Some(u::epoch(
        year,
        n(o..o + 2)?,
        n(o + 2..o + 4)?,
        n(o + 4..o + 6)?,
        n(o + 6..o + 8)?,
        n(o + 8..o + 10)?,
    ))
}

/// Organization of a DER Name, falling back to its common name.
fn name_label(name: &[u8]) -> String {
    let (mut org, mut cn) = (String::new(), String::new());
    let mut sets = name;
    while let Some((_, set, rest)) = tlv(sets) {
        sets = rest;
        let Some((_, atv, _)) = tlv(set) else {
            continue;
        };
        let Some((6, oid, value)) = tlv(atv) else {
            continue;
        };
        let Some((_, text, _)) = tlv(value) else {
            continue;
        };
        let text = u::clean(&String::from_utf8_lossy(text), 60);
        match oid {
            [0x55, 0x04, 0x0a] => org = text,
            [0x55, 0x04, 0x03] => cn = text,
            _ => {}
        }
    }
    if org.is_empty() {
        cn
    } else {
        org
    }
}

fn parse_cert(der: &[u8]) -> Option<CertInfo> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, after_tbs) = tlv(cert)? else {
        return None;
    };
    let (mut tag, mut val, mut rest) = tlv(tbs)?;
    if tag == 0xa0 {
        (tag, val, rest) = tlv(rest)?;
    }
    let _serial = (tag, val);
    let (_, _sigalg, rest) = tlv(rest)?;
    let (_, issuer, rest) = tlv(rest)?;
    let (_, validity, rest) = tlv(rest)?;
    let (_, subject, rest) = tlv(rest)?;
    let (_, spki, _) = tlv(rest)?;
    let (t1, nb, v2) = tlv(validity)?;
    let (t2, na, _) = tlv(v2)?;

    let (_, outer_alg, _) = tlv(after_tbs)?;
    let (6, sig_oid, _) = tlv(outer_alg)? else {
        return None;
    };
    let weak_signature = match sig_oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] => Some("sha1"),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04] => Some("md5"),
        _ => None,
    };
    let rsa_bits = (|| {
        let (_, alg, key) = tlv(spki)?;
        let (6, oid, _) = tlv(alg)? else { return None };
        if oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
            return None;
        }
        let (3, bits, _) = tlv(key)? else { return None };
        let (0x30, rsa, _) = tlv(bits.get(1..)?)? else {
            return None;
        };
        let (2, modulus, _) = tlv(rsa)? else {
            return None;
        };
        Some(modulus.iter().skip_while(|b| **b == 0).count() * 8)
    })();
    Some(CertInfo {
        not_before: der_time(t1, nb)?,
        not_after: der_time(t2, na)?,
        self_signed: issuer == subject,
        issuer: name_label(issuer),
        weak_signature,
        rsa_bits,
    })
}

/// Stable class of a rustls certificate error, from its Debug form.
fn classify(err: &str) -> &'static str {
    let e = err.to_ascii_lowercase();
    if e.contains("notvalidforname") {
        "hostname"
    } else if e.contains("unknownissuer") {
        "issuer"
    } else if e.contains("notvalidyet") {
        "not-yet-valid"
    } else if e.contains("expired") {
        "expired"
    } else if e.contains("revoked") {
        "revoked"
    } else if e.contains("badsignature") || e.contains("unsupportedsignature") {
        "signature"
    } else {
        "other"
    }
}

/// `verdict` is `None` when the chain verified, else the verifier's error text.
fn analyze_cert(info: &CertInfo, verdict: Option<&str>, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(bucket) = u::expiry_bucket(info.not_after - now) {
        let (severity, title) = match bucket {
            "expired" => (Severity::Critical, "certificate has expired"),
            "<7d" => (Severity::High, "certificate expires in under 7 days"),
            "<14d" => (Severity::Medium, "certificate expires in under 14 days"),
            _ => (Severity::Low, "certificate expires in under 30 days"),
        };
        out.push(Finding::new("cert-expiry", severity, title).with("expires_in", bucket));
    }
    match verdict.map(classify) {
        None | Some("expired") => {}
        Some("hostname") => out.push(Finding::new("cert-hostname-mismatch", Severity::High, "certificate is not valid for this hostname")),
        Some("issuer") if info.self_signed => out.push(Finding::new("cert-self-signed", Severity::High, "certificate is self-signed")),
        Some("issuer") => out.push(Finding::new(
            "cert-untrusted-chain",
            Severity::High,
            "certificate chain does not lead to a trusted root (missing intermediate or private CA)",
        )),
        Some("not-yet-valid") => out.push(Finding::new("cert-not-yet-valid", Severity::High, "certificate is not valid yet")),
        Some(class) => out.push(Finding::new("cert-invalid", Severity::High, "certificate fails validation").with("reason", class)),
    }
    if let Some(alg) = info.weak_signature {
        out.push(
            Finding::new(
                "cert-weak-signature",
                Severity::Medium,
                format!("certificate signed with {alg}"),
            )
            .with("algorithm", alg),
        );
    }
    if let Some(bits) = info.rsa_bits.filter(|b| *b < 2048) {
        out.push(
            Finding::new(
                "cert-weak-key",
                Severity::High,
                "certificate RSA key is shorter than 2048 bits",
            )
            .with("bits", bits),
        );
    }
    if !info.issuer.is_empty() {
        out.push(
            Finding::new("cert-issuer", Severity::Info, "certificate issuer")
                .with("issuer", info.issuer.as_str()),
        );
    }
    out
}

// ---------------------------------------------------------------- rustls handshake

/// Runs the real WebPKI verification, remembers its verdict, and lets the handshake finish.
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Mutex<Option<String>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        {
            *self.verdict.lock().unwrap() = Some(format!("{e:?}"));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Leaf certificate (DER) and the verification verdict. No application data is exchanged.
fn handshake(
    addr: &SocketAddr,
    host: &str,
    timeout: Duration,
) -> Result<(Vec<u8>, Option<String>)> {
    // Same ring provider ureq uses; the deprecation only concerns post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let inner = WebPkiServerVerifier::builder_with_provider(roots, provider.clone()).build()?;
    let recorder = Arc::new(Recorder {
        inner,
        verdict: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut sock = (0..2)
        .find_map(|_| TcpStream::connect_timeout(addr, timeout).ok())
        .ok_or_else(|| anyhow!("TLS port unreachable"))?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let leaf = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| anyhow!("server sent no certificate"))?;
    let verdict = recorder.verdict.lock().unwrap().clone();
    Ok((leaf.as_ref().to_vec(), verdict))
}

// ---------------------------------------------------------------- HTTP side

/// Plain-HTTP response for the same host: must redirect to HTTPS.
fn analyze_redirect(r: &Response) -> Vec<Finding> {
    if r.status == 0 {
        return Vec::new();
    }
    let to_https = (300..400).contains(&r.status)
        && r.header("location")
            .is_some_and(|l| l.trim().to_ascii_lowercase().starts_with("https://"));
    if to_https || r.status >= 400 {
        return Vec::new();
    }
    vec![Finding::new(
        "no-https-redirect",
        Severity::Medium,
        "plain HTTP is served without redirecting to HTTPS",
    )
    .with("status", r.status)]
}

/// HSTS present but short of hstspreload.org requirements. Absence is the `headers` scanner's job.
fn analyze_hsts(root: &Response) -> Vec<Finding> {
    let Some(h) = root.header("strict-transport-security") else {
        return Vec::new();
    };
    let low = h.to_ascii_lowercase();
    let parts: Vec<&str> = low.split(';').map(str::trim).collect();
    let max_age = parts
        .iter()
        .find_map(|p| p.strip_prefix("max-age="))
        .and_then(|v| v.trim_matches('"').parse::<u64>().ok())
        .unwrap_or(0);
    let mut missing = Vec::new();
    if !parts.contains(&"includesubdomains") {
        missing.push("includeSubDomains");
    }
    if max_age < 31_536_000 {
        missing.push("max-age>=31536000");
    }
    let wants = parts.contains(&"preload");
    if !wants {
        missing.push("preload");
    }
    if missing.is_empty() {
        return Vec::new();
    }
    let (severity, title) = if wants {
        (
            Severity::Low,
            "HSTS has preload directive but does not meet preload requirements",
        )
    } else {
        (Severity::Info, "HSTS is not eligible for the preload list")
    };
    vec![Finding::new("hsts-not-preloadable", severity, title).with("missing", missing)]
}

impl Scanner for Tls {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "certificate expiry buckets, hostname/chain validity, weak protocols and ciphers, HTTP->HTTPS redirect, HSTS preload"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        if !target.is_https() {
            return Ok(Vec::new());
        }
        let host = target.host().to_string();
        let port = u::port_of(&target.url);
        let timeout =
            Duration::from_secs(ctx.opt_int(NAME, target, "timeout", 8).clamp(1, 30) as u64);
        let addr = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| anyhow!("cannot resolve host: {}", u::clean(&e.to_string(), 80)))?
            .min()
            .ok_or_else(|| anyhow!("host has no address"))?;
        let mut out = Vec::new();

        let mut versions = Vec::new();
        if ctx.opt_bool(NAME, target, "protocols", true) {
            for (name, v) in VERSIONS {
                let suites = if *v == 0x0304 { TLS13 } else { MODERN };
                versions.push((*name, probe(&addr, &host, *v, suites, timeout)?));
            }
            out.extend(analyze_protocols(&versions));
        }
        if ctx.opt_bool(NAME, target, "ciphers", true) {
            let mut classes = Vec::new();
            for (class, suites, _, _) in WEAK {
                classes.push((*class, probe(&addr, &host, 0x0303, suites, timeout)?));
            }
            out.extend(analyze_ciphers(&classes));
        }

        match handshake(&addr, &host, timeout) {
            Ok((leaf, verdict)) => match parse_cert(&leaf) {
                Some(info) => out.extend(analyze_cert(&info, verdict.as_deref(), u::now())),
                None => out.push(Finding::new(
                    "cert-unparseable",
                    Severity::Medium,
                    "certificate could not be parsed",
                )),
            },
            Err(e) => {
                let modern = versions.iter().any(|(n, o)| {
                    (*n == "tls1.2" || *n == "tls1.3") && matches!(o, Outcome::Accept(_))
                });
                if modern || versions.is_empty() {
                    bail!("TLS handshake failed: {}", u::clean(&e.to_string(), 120));
                }
            }
        }

        if ctx.opt_bool(NAME, target, "http_redirect", true) && port == 443 {
            let r = u::send(
                ctx,
                Request::get(&format!("http://{host}/"))
                    .no_redirects()
                    .max_bytes(4096),
            );
            out.extend(analyze_redirect(&r));
        }
        let root = ctx.fetch(&target.url);
        if root.status != 0 {
            out.extend(analyze_hsts(&root));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use u::resp;

    /// Self-signed, RSA-1024, sha1WithRSA, O=Q Test Org, valid 2026-12-06 .. 2126-11-12.
    const WEAK_CERT: &str = "3082021730820180a003020102020101300d06092a864886f70d0101050500302631133011060355040a0c0a512054657374204f7267310f300d06035504030c06712e746573743020170d3236313230363037323735395a180f32313236313131323037323735395a302631133011060355040a0c0a512054657374204f7267310f300d06035504030c06712e7465737430819f300d06092a864886f70d010101050003818d0030818902818100ae552a6ecc7fb8141b19810fb11c42b7d1b3db062d7ef4ad17cfc0bb9b8829122d89a865db4237151c6cb82700568003b5c20bd09fedc21fbe243b1183102e509e198d99a119cd9130f4fadc303344301c114fc974badd2a30db713e81d1d9651595d39827205436f4dddbc6a9a1f36f3f09210af616297bdfb41b6b4ea0be470203010001a3533051301d0603551d0e041604140cc043cc809ba9e5792159b154cc70c9d4ca8670301f0603551d230418301680140cc043cc809ba9e5792159b154cc70c9d4ca8670300f0603551d130101ff040530030101ff300d06092a864886f70d010105050003818100a5c0345f03f254caabb35eb5c7435a446e1317c6bae36de1cfdc020245348875532ce303982545b55bb85e69c37af786969b31364495995343d6f5eef3dfcb3f8af435a5bf5e0c8dd6a0b233fe760c5a099b90f6a27b1d8343d6c2b6f022051ee50c7c04d3f9c1c1824af8ec66b6511070255048e93737b8bab99087814fb3cf";
    /// Self-signed, P-256, ecdsa-with-SHA256, CN=leaf.test.
    const EC_CERT: &str = "3082016d30820112a003020102020102300a06082a8648ce3d04030230143112301006035504030c096c6561662e746573743020170d3236313230363037323735395a180f32313236313131323037323735395a30143112301006035504030c096c6561662e746573743059301306072a8648ce3d020106082a8648ce3d030107034200046dda1581d0283ffeff4fce001ef2a5293f1a6cc76700dd31b95f41fb6ff34001ac3dd068f46eaaf6579051f03fd61ebe82004c7cd52de76adf4d66db16a9dd90a3533051301d0603551d0e041604142a93b8c8eb9bca9f8922611e5c12a78ad28e3fa7301f0603551d230418301680142a93b8c8eb9bca9f8922611e5c12a78ad28e3fa7300f0603551d130101ff040530030101ff300a06082a8648ce3d040302034900304602210082a0ba47a51fbda120fbdc7552445295e36dbb4915e8aa57ef1dce00b8305ae1022100f8c728540f6d001ef07759f04c08898894c711f8b7ed2ef6b6497d06a5db7430";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn keys(f: Vec<Finding>) -> Vec<String> {
        f.into_iter().map(|f| f.key).collect()
    }

    #[test]
    fn hello_is_well_formed_and_deterministic() {
        let h = client_hello("example.com", 0x0303, MODERN);
        assert_eq!(h, client_hello("example.com", 0x0303, MODERN));
        assert_eq!((h[0], &h[1..3]), (0x16, &[3u8, 1][..]));
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
        assert_eq!(
            u32::from_be_bytes([0, h[6], h[7], h[8]]) as usize,
            h.len() - 9
        );
        assert_eq!(&h[9..11], &[3, 3]);
        assert_eq!(&client_hello("example.com", 0x0300, MODERN)[1..3], &[3, 0]);
        let ip = client_hello("192.0.2.1", 0x0304, TLS13);
        assert!(ip.len() < client_hello("example.com", 0x0304, TLS13).len());
    }

    fn server_hello(legacy: u16, suite: u16, supported: Option<u16>) -> Vec<u8> {
        let mut b = vec![2, 0, 0, 0];
        b.extend(legacy.to_be_bytes());
        b.extend([0u8; 32]);
        b.push(0);
        b.extend(suite.to_be_bytes());
        b.push(0);
        let e = supported
            .map(|v| ext(0x002b, &v.to_be_bytes()))
            .unwrap_or_default();
        b.extend((e.len() as u16).to_be_bytes());
        b.extend(e);
        b
    }

    #[test]
    fn replies() {
        assert_eq!(
            parse_reply(22, &server_hello(0x0301, 0x002f, None), 0x0301),
            Outcome::Accept(0x002f)
        );
        assert_eq!(
            parse_reply(22, &server_hello(0x0303, 0x1301, Some(0x0304)), 0x0304),
            Outcome::Accept(0x1301)
        );
        assert_eq!(
            parse_reply(22, &server_hello(0x0303, 0xc02f, None), 0x0301),
            Outcome::Reject
        );
        assert_eq!(parse_reply(21, &[2, 70], 0x0300), Outcome::Reject);
        assert_eq!(parse_reply(22, &[2, 0], 0x0303), Outcome::Reject);
    }

    #[test]
    fn protocol_and_cipher_findings() {
        let a = Outcome::Accept(0x002f);
        let old = [
            ("sslv3", Outcome::Reject),
            ("tls1.0", a),
            ("tls1.1", a),
            ("tls1.2", a),
            ("tls1.3", Outcome::Reject),
        ];
        assert_eq!(
            keys(analyze_protocols(&old)),
            [
                "protocol:tls1.0",
                "protocol:tls1.1",
                "protocol-missing:tls1.3"
            ]
        );
        let good = [
            ("sslv3", Outcome::Reject),
            ("tls1.0", Outcome::Reject),
            ("tls1.1", Outcome::Reject),
            ("tls1.2", a),
            ("tls1.3", a),
        ];
        assert!(analyze_protocols(&good).is_empty());
        let c = analyze_ciphers(&[
            ("null", Outcome::Reject),
            ("3des", Outcome::Accept(0x000a)),
            ("rsa-kx", a),
        ]);
        assert_eq!(c[0].evidence["suite"], "0x000a");
        assert_eq!(keys(c), ["cipher:3des", "cipher:rsa-kx"]);
    }

    #[test]
    fn certificate_parsing_and_findings() {
        let info = parse_cert(&unhex(WEAK_CERT)).unwrap();
        assert_eq!(
            info.not_before / 86_400,
            u::epoch(2026, 12, 6, 0, 0, 0) / 86_400
        );
        assert_eq!(
            info.not_after / 86_400,
            u::epoch(2126, 11, 12, 0, 0, 0) / 86_400
        );
        assert_eq!(
            (info.self_signed, info.issuer.as_str()),
            (true, "Q Test Org")
        );
        assert_eq!(
            (info.weak_signature, info.rsa_bits),
            (Some("sha1"), Some(1024))
        );
        let ec = parse_cert(&unhex(EC_CERT)).unwrap();
        assert_eq!(
            (ec.issuer.as_str(), ec.weak_signature, ec.rsa_bits),
            ("leaf.test", None, None)
        );
        assert!(parse_cert(b"\x30\x03abc").is_none() && parse_cert(&[]).is_none());

        let day = 86_400;
        let unknown = "InvalidCertificate(UnknownIssuer)";
        let out = analyze_cert(&info, Some(unknown), info.not_after - 10 * day);
        assert_eq!(out[0].evidence["expires_in"], "<14d");
        assert_eq!(
            keys(out),
            [
                "cert-expiry",
                "cert-self-signed",
                "cert-weak-signature",
                "cert-weak-key",
                "cert-issuer"
            ]
        );
        // Evidence must not change from one day to the next inside a bucket.
        let d = |n: i64| {
            analyze_cert(&ec, None, ec.not_after - n * day)
                .iter()
                .map(|f| f.digest())
                .collect::<Vec<_>>()
        };
        assert_eq!(d(20), d(25));
        assert_eq!(keys(analyze_cert(&ec, None, 0)), ["cert-issuer"]);
        let name = "InvalidCertificate(NotValidForNameContext { expected: DnsName(\"x\"), presented: [] })";
        assert_eq!(
            keys(analyze_cert(&ec, Some(name), 0)),
            ["cert-hostname-mismatch", "cert-issuer"]
        );
        let chain = CertInfo {
            not_after: 1 << 40,
            ..Default::default()
        };
        assert_eq!(
            keys(analyze_cert(&chain, Some(unknown), -1)),
            ["cert-untrusted-chain"]
        );
        let expired = analyze_cert(&ec, Some("InvalidCertificate(Expired)"), ec.not_after + day);
        assert_eq!(
            (expired[0].key.as_str(), expired[0].severity),
            ("cert-expiry", Severity::Critical)
        );
        assert_eq!(expired.len(), 2);
    }

    #[test]
    fn redirect_and_hsts() {
        assert!(
            analyze_redirect(&resp(301, &[("location", "https://example.com/")], "")).is_empty()
        );
        assert!(analyze_redirect(&resp(0, &[], "")).is_empty());
        assert_eq!(
            keys(analyze_redirect(&resp(200, &[], "hi"))),
            ["no-https-redirect"]
        );
        assert_eq!(
            keys(analyze_redirect(&resp(
                302,
                &[("location", "http://www.example.com/")],
                ""
            ))),
            ["no-https-redirect"]
        );

        let h = |v: &str| analyze_hsts(&resp(200, &[("strict-transport-security", v)], ""));
        assert!(h("max-age=63072000; includeSubDomains; preload").is_empty());
        assert!(analyze_hsts(&resp(200, &[], "")).is_empty());
        let f = h("max-age=300");
        assert_eq!(
            f[0].evidence["missing"],
            serde_json::json!(["includeSubDomains", "max-age>=31536000", "preload"])
        );
        assert_eq!(h("max-age=300; preload")[0].severity, Severity::Low);
    }
}
