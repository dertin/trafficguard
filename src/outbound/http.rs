//! Response signals are evaluated once, at header receipt. None of these
//! signals authorizes replay or changes a circuit by itself.
use std::time::Duration;
use time::{OffsetDateTime, PrimitiveDateTime, macros::format_description};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Hint {
    Missing,
    Invalid,
    TooLong,
    Until(Duration),
}
#[derive(Clone, Copy)]
pub struct Receipt {
    pub monotonic: Duration,
    pub utc: OffsetDateTime,
    pub horizon: Duration,
}
fn date(text: &str, now: OffsetDateTime) -> Option<OffsetDateTime> {
    if !text.is_ascii() || text.len() > 64 {
        return None;
    }
    let (normalized, format) = if text.contains('-') {
        let (day, rest) = text.split_once(", ")?;
        if rest.len() != 22 {
            return None;
        }
        let short = rest.get(7..9)?.parse::<i32>().ok()?;
        let now = now.to_offset(time::UtcOffset::UTC);
        let upper = now.year() + 50;
        let mut year = upper - (upper - short).rem_euclid(100);
        let candidate = format!("{}{:04}{}", &rest[..7], year, &rest[9..]);
        let time = PrimitiveDateTime::parse(
            &candidate,
            format_description!("[day]-[month repr:short]-[year] [hour]:[minute]:[second] GMT"),
        )
        .ok()?;
        if year == upper
            && (time.month(), time.day(), time.time()) > (now.month(), now.day(), now.time())
        {
            year -= 100
        }
        (
            format!("{day}, {}{year:04}{}", &rest[..7], &rest[9..]),
            format_description!(
                "[weekday repr:long], [day]-[month repr:short]-[year] [hour]:[minute]:[second] GMT"
            ),
        )
    } else if text.contains(',') {
        (
            text.to_owned(),
            format_description!(
                "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
            ),
        )
    } else {
        (
            text.to_owned(),
            format_description!(
                "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
            ),
        )
    };
    let parsed = PrimitiveDateTime::parse(&normalized, format)
        .ok()?
        .assume_utc();
    (parsed.format(format).ok()? == normalized).then_some(parsed)
}
fn ows(input: &str) -> &str {
    input.trim_matches([' ', '\t'])
}
impl Receipt {
    pub(super) fn deadline(self, delay: Duration) -> Hint {
        if delay > self.horizon {
            return Hint::TooLong;
        }
        self.monotonic
            .checked_add(delay)
            .map_or(Hint::TooLong, Hint::Until)
    }
    /// Pass all Retry-After field lines, and a single fresh Date if available.
    /// The boolean flags discrepancies above two seconds. Prefer the longer
    /// delay when clocks disagree beyond that tolerance.
    pub fn retry_after(self, lines: &[&str], fresh_date: Option<&str>) -> (Hint, bool) {
        let [line] = lines else {
            return (
                if lines.is_empty() {
                    Hint::Missing
                } else {
                    Hint::Invalid
                },
                false,
            );
        };
        let text = ows(line);
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
            return (
                text.parse::<u64>()
                    .map_or(Hint::TooLong, |v| self.deadline(Duration::from_secs(v))),
                false,
            );
        }
        let Some(target) = date(text, self.utc) else {
            return (Hint::Invalid, false);
        };
        let server = fresh_date
            .and_then(|d| date(ows(d), self.utc))
            .unwrap_or(self.utc);
        let skew = (server - self.utc).abs() > time::Duration::seconds(2);
        let base = if skew { server.min(self.utc) } else { server };
        (
            self.deadline((target - base).try_into().unwrap_or_default()),
            skew,
        )
    }
}

#[derive(Debug, Default)]
pub struct Pause {
    until: Duration,
    review: bool,
    generation: u64,
}
impl Pause {
    pub(super) fn reviewed(&mut self, generation: u64) -> Result<(), super::Error> {
        if generation <= self.generation {
            return Err(super::Error::InvalidConfig);
        }
        self.generation = generation;
        self.review = false;
        Ok(())
    }
    pub fn apply(
        &mut self,
        now: Duration,
        hint: Hint,
        exhausted_reset: Option<Duration>,
        quota_exceeded: bool,
    ) {
        let deadline = match hint {
            Hint::TooLong => {
                self.review = true;
                return;
            }
            Hint::Until(t) => t,
            Hint::Missing | Hint::Invalid => match exhausted_reset {
                Some(t) => t,
                None if quota_exceeded && now >= self.until => {
                    let Some(end) = now.checked_add(Duration::from_secs(1)) else {
                        self.review = true;
                        return;
                    };
                    end
                }
                None => return,
            },
        };
        self.until = self.until.max(deadline);
    }
    pub fn active(&self, now: Duration) -> Option<Hint> {
        if self.review {
            Some(Hint::TooLong)
        } else if self.until > now {
            Some(Hint::Until(self.until))
        } else {
            None
        }
    }
}

#[cfg(feature = "quota-headers")]
pub mod quota;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Circuit {
    Healthy,
    Failure,
    Neutral,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Group,
    Destination,
    Attempt,
    None,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Classification {
    pub circuit: Circuit,
    pub scope: Scope,
    pub candidate: bool,
}
/// Classify completed HTTP responses. Eligibility is never authorization.
pub fn classify(status: u16, confirmed_quota: bool, hint: Hint, abnormal: bool) -> Classification {
    let (circuit, scope, eligible) = match status {
        429 => (Circuit::Neutral, Scope::Group, true),
        403 if confirmed_quota => (Circuit::Neutral, Scope::Group, true),
        503 if matches!(hint, Hint::Until(_) | Hint::TooLong) => {
            (Circuit::Failure, Scope::Destination, true)
        }
        408 | 500 | 502 | 503 | 504 => (Circuit::Failure, Scope::Attempt, true),
        200..=499 => (Circuit::Healthy, Scope::None, false),
        _ => (Circuit::Neutral, Scope::None, false),
    };
    Classification {
        circuit,
        scope,
        candidate: eligible && !abnormal && hint != Hint::TooLong,
    }
}

#[cfg(feature = "legacy-headers")]
pub mod legacy;

use super::Error;
use reqwest::{
    Client, Method, Request, Url,
    header::{AUTHORIZATION, HeaderMap, HeaderValue},
};
pub(super) struct Transport {
    client: Client,
    origin: Url,
}
impl Transport {
    pub(super) fn builder(
        connect: Duration,
        attempt: Duration,
        pool: usize,
    ) -> reqwest::ClientBuilder {
        Client::builder()
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(connect)
            .read_timeout(attempt)
            .timeout(attempt)
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(pool)
    }
    pub(super) fn build(origin: &str, builder: reqwest::ClientBuilder) -> Result<Self, Error> {
        let url = Url::parse(origin).map_err(|_| Error::InvalidOrigin)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || url.port_or_known_default() != Some(443)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || origin != format!("https://{}", url.host_str().unwrap_or_default())
        {
            return Err(Error::InvalidOrigin);
        }
        Ok(Self {
            client: builder.build().map_err(|_| Error::InvalidConfig)?,
            origin: url,
        })
    }
    pub(super) fn prepare(
        &self,
        method: Method,
        template: &str,
        path: &str,
        headers: HeaderMap,
        auth: Option<&str>,
        body: bytes::Bytes,
    ) -> Result<Request, Error> {
        if !path.starts_with('/')
            || path.len() > 4096
            || path.contains("//")
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-".contains(&b))
        {
            return Err(Error::InvalidOrigin);
        }
        if template.split('/').count() != path.split('/').count()
            || !template
                .split('/')
                .zip(path.split('/'))
                .all(|(rule, segment)| {
                    rule == segment
                        || (rule.starts_with('{') && rule.ends_with('}') && !segment.is_empty())
                })
        {
            return Err(Error::InvalidOrigin);
        }
        if headers
            .keys()
            .any(|h| !matches!(h.as_str(), "accept" | "content-type" | "idempotency-key"))
        {
            return Err(Error::InvalidOrigin);
        }
        let url = self.origin.join(path).map_err(|_| Error::InvalidOrigin)?;
        if url.origin() != self.origin.origin() || url.path() != path {
            return Err(Error::InvalidOrigin);
        }
        let mut builder = self.client.request(method, url).headers(headers).body(body);
        if let Some(value) = auth {
            let mut token = HeaderValue::from_str(value).map_err(|_| Error::InvalidConfig)?;
            token.set_sensitive(true);
            builder = builder.header(AUTHORIZATION, token);
        }
        builder.build().map_err(|_| Error::InvalidConfig)
    }
    pub(super) async fn send(&self, request: Request) -> Result<reqwest::Response, Error> {
        self.client.execute(request).await.map_err(|error| {
            if error.is_connect() && !error.is_timeout() {
                Error::Connection
            } else {
                Error::Transport {
                    timeout: error.is_timeout(),
                    status: None,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;
