//! Domain registration watch over RDAP: expiry threshold crossings, registrar and nameserver
//! changes, missing transfer lock. One keyless request per run.
use super::osint::{capped, clean, is_public_name, registrable, source};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::{bail, Result};
use serde_json::Value;

pub struct Rdap;

/// Days since 1970-01-01 for a `YYYY-MM-DD...` timestamp.
pub fn days_from_date(s: &str) -> Option<i64> {
    let mut it = s.get(..10)?.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    Some(era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468)
}

/// `today` in days since the epoch, so the analysis stays pure. Expiry is reported as a
/// threshold bucket, never a day count, so it changes at most four times a year.
pub fn analyze(v: &Value, today: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let list = |x: &Value, f: &dyn Fn(&Value) -> Option<String>| -> Vec<String> {
        x.as_array().into_iter().flatten().filter_map(f).collect()
    };
    let status = list(&v["status"], &|s| {
        s.as_str().map(|s| clean(&s.to_ascii_lowercase(), 40))
    });
    let ns = list(&v["nameservers"], &|n| {
        n["ldhName"]
            .as_str()
            .map(|s| clean(&s.to_ascii_lowercase(), 60))
    });
    let registrar = v["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| {
            e["roles"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x == "registrar"))
        })
        .and_then(|e| {
            e["vcardArray"][1]
                .as_array()?
                .iter()
                .find(|p| p[0] == "fn")
                .and_then(|p| p[3].as_str())
        })
        .unwrap_or("");
    out.push(
        Finding::new("registration", Severity::Info, "domain registration")
            .with("registrar", clean(registrar, 60))
            .with("nameservers", capped(ns, 8))
            .with(
                "dnssec",
                v["secureDNS"]["delegationSigned"]
                    .as_bool()
                    .unwrap_or(false),
            ),
    );
    let locked = status.iter().any(|s| s.contains("transfer prohibited"));
    if !locked {
        out.push(
            Finding::new(
                "no-transfer-lock",
                Severity::Low,
                "domain has no transfer lock",
            )
            .with("status", capped(status.clone(), 8)),
        );
    }
    for bad in ["hold", "pending delete", "redemption period"] {
        if status.iter().any(|s| s.contains(bad)) {
            out.push(Finding::new(
                format!("status:{}", bad.replace(' ', "-")),
                Severity::High,
                format!("domain status includes {bad}"),
            ));
        }
    }
    let expiry = v["events"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["eventAction"] == "expiration")
        .and_then(|e| days_from_date(e["eventDate"].as_str()?));
    if let Some(left) = expiry.map(|d| d - today) {
        let (sev, bucket) = match left {
            i64::MIN..=0 => (Severity::Critical, "expired"),
            1..=7 => (Severity::High, "<7d"),
            8..=30 => (Severity::Medium, "<30d"),
            31..=90 => (Severity::Low, "<90d"),
            _ => return out,
        };
        out.push(
            Finding::new(
                "expiry",
                sev,
                format!("domain registration expiry: {bucket}"),
            )
            .with("expires_in", bucket),
        );
    }
    out
}

impl Scanner for Rdap {
    fn name(&self) -> &'static str {
        "rdap"
    }
    fn description(&self) -> &'static str {
        "domain registration (RDAP): expiry thresholds, registrar/nameserver change, transfer lock"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let host = target.host().to_ascii_lowercase();
        if !is_public_name(&host) {
            return Ok(Vec::new());
        }
        let mut domain = ctx.opt_str(self.name(), target, "domain", "");
        if domain.is_empty() {
            domain = registrable(&host);
        }
        let base = ctx.opt_str(self.name(), target, "server", "https://rdap.org");
        let url = format!("{}/domain/{domain}", base.trim_end_matches('/'));
        let r = source(
            ctx,
            "rdap",
            Request::get(&url).header("Accept", "application/rdap+json"),
        )?;
        if r.status == 404 {
            // Not registered, or the TLD has no RDAP service: both are worth one stable line.
            return Ok(vec![Finding::new(
                "not-found",
                Severity::Info,
                format!("no RDAP record for {}", clean(&domain, 80)),
            )]);
        }
        let v: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        if !r.ok() || v["objectClassName"] != "domain" {
            bail!("rdap returned HTTP {} without a domain record", r.status);
        }
        let today = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64 / 86400)
            .unwrap_or(0);
        Ok(analyze(&v, today))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(status: &[&str], expires: &str) -> Value {
        json!({
            "objectClassName": "domain",
            "status": status,
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example\nRegistrar"]]]}],
            "events": [{"eventAction": "expiration", "eventDate": expires},
                       {"eventAction": "last update of RDAP database", "eventDate": "2026-12-06T07:16:30Z"}],
            "nameservers": [{"ldhName": "NS2.EXAMPLE.NET"}, {"ldhName": "ns1.example.net"}],
            "secureDNS": {"delegationSigned": true}
        })
    }

    #[test]
    fn date_math() {
        assert_eq!(days_from_date("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(days_from_date("2000-03-01"), Some(11017));
        assert_eq!(days_from_date("2027-08-13T04:00:00Z"), Some(21043));
        assert_eq!(days_from_date("garbage"), None);
    }

    #[test]
    fn healthy_domain_is_one_stable_inventory_line() {
        let today = days_from_date("2026-12-06").unwrap();
        let v = record(&["client transfer prohibited"], "2027-08-13T04:00:00Z");
        let f = analyze(&v, today);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["registrar"], "Example Registrar");
        assert_eq!(
            f[0].evidence["nameservers"],
            json!(["ns1.example.net", "ns2.example.net"])
        );
        // The next day, and a refreshed RDAP database timestamp, change nothing.
        assert_eq!(analyze(&v, today + 1), f);
    }

    #[test]
    fn expiry_thresholds_and_lock() {
        let today = days_from_date("2026-12-06").unwrap();
        let sev = |date: &str| {
            analyze(&record(&["active"], date), today)
                .into_iter()
                .find(|f| f.key == "expiry")
                .map(|f| f.severity)
        };
        assert_eq!(sev("2027-02-01"), Some(Severity::Low));
        assert_eq!(sev("2026-12-20"), Some(Severity::Medium));
        assert_eq!(sev("2026-12-09"), Some(Severity::High));
        assert_eq!(sev("2026-12-01"), Some(Severity::Critical));
        assert_eq!(sev("2028-01-01"), None);
        let f = analyze(&record(&["active", "client hold"], "2028-01-01"), today);
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["registration", "no-transfer-lock", "status:hold"]);
    }
}
