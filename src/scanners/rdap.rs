//! Domain registration via RDAP: expiry bucket, registrar, lock/hold status, registry nameservers.
use super::domutil::{clean, domain_for, parse_day, today, valid_name};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::{bail, Result};
use serde_json::Value;

pub struct Rdap;

const NAME: &str = "rdap";

/// Statuses that mean the domain is leaving, or has left, the owner's control.
const BAD_STATUS: &[(&str, Severity)] = &[
    ("pending delete", Severity::Critical),
    ("redemption period", Severity::Critical),
    ("client hold", Severity::High),
    ("server hold", Severity::High),
    ("pending transfer", Severity::High),
    ("auto renew period", Severity::Low),
];

impl Scanner for Rdap {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "domain registration (RDAP): expiry bucket, registrar, transfer lock/hold status, nameservers"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let Some(domain) = domain_for(ctx, NAME, target) else {
            return Ok(Vec::new()); // IP or single-label host: nothing is registered
        };
        let server = ctx.opt_str(NAME, target, "server", "https://rdap.org");
        let url = format!("{}/domain/{domain}", server.trim_end_matches('/'));
        let r = ctx.send(Request::get(&url).header("Accept", "application/rdap+json"));
        match r.status {
            200 => {}
            // rdap.org answers 404 for a TLD without RDAP; a registry answers 404 for an unregistered name.
            404 => return Ok(vec![no_data(&domain)]),
            0 => bail!("RDAP request for {domain} failed: {}", clean(&r.error, 120)),
            s => bail!("RDAP server answered HTTP {s} for {domain}"),
        }
        let Ok(v) = serde_json::from_slice::<Value>(&r.body) else {
            bail!("RDAP response for {domain} is not JSON")
        };
        if v.get("objectClassName").and_then(Value::as_str) != Some("domain") {
            bail!("RDAP response for {domain} is not a domain object");
        }
        Ok(analyze(&domain, &v, today()))
    }
}

fn no_data(domain: &str) -> Finding {
    Finding::new(
        "no-rdap-data",
        Severity::Info,
        format!("no RDAP record for {domain} (TLD without RDAP, or not a registered domain)"),
    )
    .with("domain", domain)
}

fn strings(v: Option<&Value>, field: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = v
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| match field {
            Some(f) => x.get(f),
            None => Some(x),
        })
        .filter_map(Value::as_str)
        .map(|s| clean(&s.to_ascii_lowercase(), 60))
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out.truncate(12);
    out
}

fn event_day(v: &Value, action: &str) -> Option<(String, i64)> {
    let e = v.get("events")?.as_array()?.iter().find(|e| {
        e.get("eventAction")
            .and_then(Value::as_str)
            .is_some_and(|a| a.eq_ignore_ascii_case(action))
    })?;
    let ts = e.get("eventDate")?.as_str()?;
    Some((ts.get(..10)?.to_string(), parse_day(ts)?))
}

fn registrar(v: &Value) -> Option<(String, String)> {
    let e = v.get("entities")?.as_array()?.iter().find(|e| {
        e.get("roles")
            .and_then(Value::as_array)
            .is_some_and(|r| r.iter().any(|x| x.as_str() == Some("registrar")))
    })?;
    let name = e
        .get("vcardArray")
        .and_then(|c| c.get(1))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|p| p.get(0).and_then(Value::as_str) == Some("fn"))
        .and_then(|p| p.get(3))
        .and_then(Value::as_str)
        .unwrap_or("");
    let id = e
        .get("publicIds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|p| p.get("identifier").and_then(Value::as_str))
        .unwrap_or("");
    Some((clean(name, 80), clean(id, 12)))
}

/// (bucket, severity) for days left; buckets only move at 60/30/14/7/0 days.
pub fn expiry_bucket(days: i64) -> (&'static str, Severity) {
    match days {
        d if d < 0 => ("expired", Severity::Critical),
        d if d < 7 => ("<7d", Severity::Critical),
        d if d < 14 => ("<14d", Severity::High),
        d if d < 30 => ("<30d", Severity::Medium),
        d if d < 60 => ("<60d", Severity::Low),
        _ => (">=60d", Severity::Info),
    }
}

pub fn analyze(domain: &str, v: &Value, today: i64) -> Vec<Finding> {
    let mut out = Vec::new();

    out.push(match event_day(v, "expiration") {
        Some((date, day)) => {
            let (bucket, sev) = expiry_bucket(day - today);
            let title = if bucket == "expired" {
                format!("registration of {domain} has expired")
            } else {
                format!("registration of {domain} expires in {bucket}")
            };
            Finding::new("expiry", sev, title)
                .with("bucket", bucket)
                .with("expires", date)
        }
        None => Finding::new(
            "expiry",
            Severity::Info,
            format!("registry publishes no expiry date for {domain}"),
        )
        .with("bucket", "unknown"),
    });

    let (name, iana_id) = registrar(v).unwrap_or_default();
    let mut f = Finding::new(
        "registrar",
        Severity::Info,
        format!(
            "{domain} registrar: {}",
            if name.is_empty() { "unknown" } else { &name }
        ),
    )
    .with("registrar", name)
    .with("iana_id", iana_id);
    // A changed registration date means the name was dropped and registered again.
    if let Some((date, _)) = event_day(v, "registration") {
        f = f.with("registered", date);
    }
    out.push(f);

    let status = strings(v.get("status"), None);
    for (s, sev) in BAD_STATUS {
        if status.iter().any(|x| x == s) {
            out.push(Finding::new(
                format!("status:{s}"),
                *sev,
                format!("{domain} has registry status \"{s}\""),
            ));
        }
    }
    if !status.iter().any(|s| s.ends_with("transfer prohibited")) {
        out.push(Finding::new(
            "no-transfer-lock",
            Severity::Medium,
            format!("{domain} has no registrar/registry transfer lock"),
        ));
    }
    out.push(
        Finding::new(
            "status",
            Severity::Info,
            format!("{domain} registry status"),
        )
        .with("status", status),
    );

    let ns: Vec<String> = strings(v.get("nameservers"), Some("ldhName"))
        .into_iter()
        .filter(|n| valid_name(n))
        .collect();
    let signed = v
        .get("secureDNS")
        .and_then(|s| s.get("delegationSigned"))
        .and_then(Value::as_bool);
    let mut f = Finding::new(
        "nameservers",
        Severity::Info,
        format!("{domain} nameservers at the registry"),
    )
    .with("nameservers", ns);
    if let Some(signed) = signed {
        f = f.with("dnssec_signed", signed);
    }
    out.push(f);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "objectClassName": "domain",
            "status": ["client transfer prohibited", "Client Delete Prohibited"],
            "entities": [{"roles": ["registrar"],
                "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example\nRegistrar  Inc"]]]}],
            "events": [
                {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                {"eventAction": "last update of RDAP database", "eventDate": "2026-12-06T07:18:45Z"}],
            "secureDNS": {"delegationSigned": true},
            "nameservers": [{"ldhName": "NS2.EXAMPLE.NET"}, {"ldhName": "ns1.example.net"}]
        })
    }

    fn by_key<'a>(f: &'a [Finding], k: &str) -> &'a Finding {
        f.iter()
            .find(|x| x.key == k)
            .unwrap_or_else(|| panic!("{k} missing"))
    }

    #[test]
    fn healthy_domain_is_inventory_only() {
        let day = parse_day("2027-08-13").unwrap();
        let f = analyze("example.com", &sample(), day - 200);
        assert!(f.iter().all(|x| x.severity == Severity::Info), "{f:?}");
        assert_eq!(by_key(&f, "expiry").evidence["bucket"], ">=60d");
        assert_eq!(
            by_key(&f, "registrar").evidence["registrar"],
            "Example Registrar Inc"
        );
        assert_eq!(by_key(&f, "registrar").evidence["registered"], "1995-08-14");
        assert_eq!(
            by_key(&f, "nameservers").evidence["nameservers"],
            json!(["ns1.example.net", "ns2.example.net"])
        );
        assert_eq!(
            by_key(&f, "status").evidence["status"],
            json!(["client delete prohibited", "client transfer prohibited"])
        );
        // The volatile "last update of RDAP database" event never reaches evidence.
        assert!(!serde_json::to_string(&f).unwrap().contains("2026-12-06"));
    }

    #[test]
    fn identical_within_a_bucket_and_changes_across() {
        let day = parse_day("2027-08-13").unwrap();
        let a = analyze("example.com", &sample(), day - 29);
        let b = analyze("example.com", &sample(), day - 15);
        assert_eq!(a, b);
        assert_eq!(by_key(&a, "expiry").severity, Severity::Medium);
        let c = analyze("example.com", &sample(), day - 3);
        assert_eq!(by_key(&c, "expiry").severity, Severity::Critical);
        assert_eq!(expiry_bucket(-1).0, "expired");
        assert_eq!(expiry_bucket(59).0, "<60d");
    }

    #[test]
    fn lost_lock_and_hold_are_flagged() {
        let mut v = sample();
        v["status"] = json!(["active", "client hold"]);
        v["events"] = json!([]);
        let f = analyze("example.com", &v, 0);
        assert_eq!(by_key(&f, "no-transfer-lock").severity, Severity::Medium);
        assert_eq!(by_key(&f, "status:client hold").severity, Severity::High);
        assert_eq!(by_key(&f, "expiry").evidence["bucket"], "unknown");
    }
}
