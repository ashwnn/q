//! Small blocking HTTP helper shared by scanners. Network errors are data, not failures.
use std::io::Read;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct Response {
    /// Final URL after redirects.
    pub url: String,
    /// 0 when the request failed before a response (see `error`).
    pub status: u16,
    /// Lower-cased names in arrival order; repeated headers appear once per value.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub error: String,
}

impl Response {
    /// First value of a header (name is case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_all(&self, name: &str) -> Vec<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub follow_redirects: bool,
    pub max_bytes: usize,
    pub timeout_secs: u64,
    pub user_agent: String,
}

impl Request {
    pub fn get(url: &str) -> Request {
        Request {
            url: url.to_string(),
            method: "GET".into(),
            headers: Vec::new(),
            follow_redirects: true,
            max_bytes: 5_000_000,
            timeout_secs: 15,
            user_agent: String::new(),
        }
    }
    pub fn method(mut self, m: &str) -> Request {
        self.method = m.to_string();
        self
    }
    pub fn header(mut self, k: &str, v: &str) -> Request {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }
    pub fn no_redirects(mut self) -> Request {
        self.follow_redirects = false;
        self
    }
    pub fn max_bytes(mut self, n: usize) -> Request {
        self.max_bytes = n;
        self
    }
}

pub fn send(req: &Request) -> Response {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(req.timeout_secs))
        .redirects(if req.follow_redirects { 5 } else { 0 })
        .user_agent(&req.user_agent)
        .build();
    let mut r = agent.request(&req.method, &req.url).set("Accept", "*/*");
    for (k, v) in &req.headers {
        r = r.set(k, v);
    }
    match r.call() {
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => read(resp, req.max_bytes),
        Err(e) => Response {
            url: req.url.clone(),
            error: e.to_string(),
            ..Default::default()
        },
    }
}

fn read(resp: ureq::Response, max: usize) -> Response {
    let mut headers = Vec::new();
    let mut names = resp.headers_names();
    names.dedup();
    let mut seen = std::collections::BTreeSet::new();
    for n in names {
        if seen.insert(n.clone()) {
            for v in resp.all(&n) {
                headers.push((n.to_ascii_lowercase(), v.to_string()));
            }
        }
    }
    let (url, status) = (resp.get_url().to_string(), resp.status());
    let mut body = Vec::new();
    let _ = resp.into_reader().take(max as u64).read_to_end(&mut body);
    Response {
        url,
        status,
        headers,
        body,
        error: String::new(),
    }
}
