//! Downloads that `fnox proxy relay` fetches itself. GitHub answers a request
//! for a log or an artifact with a redirect to a signed address on another
//! host, which needs no credential. The relay lets a program fetch exactly the
//! addresses that `fnox proxy serve` just sent it to, and nothing else on those
//! hosts: on some of them, anyone can own a name that looks like GitHub's.

use super::relay::{HEAD_TIMEOUT, Head};
use super::*;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, HeaderName, IF_RANGE, RANGE, USER_AGENT};
use reqwest::{Client, Response, Url};
use std::collections::VecDeque;
use std::error::Error;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long after the redirect a program can start the download
const VALID: Duration = Duration::from_secs(5 * 60);

/// How long the other host gets to start its answer, which it may have to put
/// together first
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// How many redirects to remember
const MOST: usize = 256;

/// The only headers passed on. A credential could be in any other.
const PASSED_ON: [HeaderName; 5] = [ACCEPT, ACCEPT_ENCODING, IF_RANGE, RANGE, USER_AGENT];

pub(super) struct Redirects {
    client: Client,
    seen: Mutex<VecDeque<(Instant, Url)>>,
}

impl Redirects {
    pub(super) fn new(client: Client) -> Self {
        Self {
            client,
            seen: Mutex::default(),
        }
    }

    /// Connects to public addresses only, and leaves redirects to the program
    pub(super) fn client() -> reqwest::ClientBuilder {
        Client::builder()
            .http1_only()
            .no_proxy()
            .connect_timeout(HEAD_TIMEOUT)
            .dns_resolver(Arc::new(DestinationResolver(Arc::default())))
            .redirect(reqwest::redirect::Policy::none())
    }

    /// Remembers where the answer that starts with `head` redirects to, if it
    /// does.
    pub(super) fn note(&self, head: &[u8]) {
        let Some(url) = redirect(&String::from_utf8_lossy(head)) else {
            return;
        };
        let mut seen = self.seen.lock().expect("nothing panics with it");
        while seen.len() >= MOST || seen.front().is_some_and(|(at, _)| at.elapsed() > VALID) {
            seen.pop_front();
        }
        seen.push_back((Instant::now(), url));
    }

    #[cfg(test)]
    pub(super) fn age(&self, by: Duration) {
        for (at, _) in self.seen.lock().unwrap().iter_mut() {
            *at -= by;
        }
    }

    /// The address of a request, if an answer redirected to it. `authority` is
    /// its `Host` header, with the port if there is one.
    pub(super) fn find(&self, authority: &str, target: &str) -> Option<Url> {
        if !target.starts_with('/') {
            return None;
        }
        let url = Url::parse(&format!("https://{authority}{target}")).ok()?;
        let seen = self.seen.lock().expect("nothing panics with it");
        seen.iter()
            .any(|(at, noted)| *noted == url && at.elapsed() <= VALID)
            .then_some(url)
    }

    /// Makes a request that `find` allowed, or returns the status and reason
    /// to refuse it with. A body is not sent.
    pub(super) async fn fetch(
        &self,
        head: &Head,
        url: Url,
    ) -> std::result::Result<Response, (u16, String)> {
        let method = match head.method.as_str() {
            "GET" => Method::GET,
            "HEAD" => Method::HEAD,
            _ => return Err((403, "only GET and HEAD can follow a redirect".into())),
        };
        let mut request = self.client.request(method, url);
        let lines = String::from_utf8_lossy(&head.bytes);
        let headers: Vec<_> = lines
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .collect();
        // Those that `Connection` names are only for the relay
        let not_passed_on: Vec<_> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
            .flat_map(|(_, names)| names.split(',').map(str::trim))
            .collect();
        for (name, value) in &headers {
            let is = |other: &str| name.eq_ignore_ascii_case(other);
            if PASSED_ON.iter().any(|passed| is(passed.as_str()))
                && !not_passed_on.iter().any(|other| is(other))
            {
                request = request.header(*name, value.trim());
            }
        }
        let Ok(sent) = tokio::time::timeout(ANSWER_TIMEOUT, request.send()).await else {
            let reason = "the direct connection failed: no answer came in time";
            return Err((502, reason.to_string()));
        };
        sent.map_err(|error| {
            // The innermost error has the reason, and doesn't show the address,
            // whose query is a secret
            let error = error.without_url();
            let mut reason: &dyn Error = &error;
            while let Some(source) = reason.source() {
                reason = source;
            }
            (502, format!("the direct connection failed: {reason}"))
        })
    }
}

/// Where an answer redirects to, if that is a place to fetch from directly
fn redirect(head: &str) -> Option<Url> {
    let mut lines = head.lines();
    let status = lines.next()?.split(' ').nth(1)?;
    if !["301", "302", "303", "307", "308"].contains(&status) {
        return None;
    }
    let (_, location) = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))?;
    let mut url = Url::parse(location.trim()).ok()?;
    url.set_fragment(None);
    // An IP address would not be looked up, and so not be checked. A user name
    // would be sent as a credential.
    let named = matches!(url.host(), Some(url::Host::Domain(_)));
    let plain = url.username().is_empty() && url.password().is_none();
    (url.scheme() == "https" && url.port().is_none() && named && plain).then_some(url)
}

/// Looks for a redirect in an answer while it passes through
pub(super) struct Watch<'a> {
    redirects: &'a Redirects,
    /// What has come of its head
    head: Vec<u8>,
    done: bool,
}

impl<'a> Watch<'a> {
    pub(super) fn new(redirects: &'a Redirects) -> Self {
        Self {
            redirects,
            head: Vec::new(),
            done: false,
        }
    }

    /// Must be called before the program gets `data`, or it could follow the
    /// redirect too early
    pub(super) fn see(&mut self, data: &[u8]) {
        if self.done {
            return;
        }
        self.head.extend_from_slice(data);
        while !self.done
            && let Some(end) = self.head.windows(4).position(|part| part == b"\r\n\r\n")
        {
            let rest = self.head.split_off(end + 4);
            let head = std::mem::replace(&mut self.head, rest);
            // The answer is still to come after one such as `100 Continue`
            let interim = head.split(|&byte| byte == b' ').nth(1);
            if !interim.is_some_and(|status| status.starts_with(b"1")) {
                self.redirects.note(&head[..end]);
                self.done = true;
            }
        }
        if self.done || self.head.len() > MAX_HEADER_BYTES {
            self.done = true;
            self.head = Vec::new();
        }
    }
}
