//! The source connector for Shodan exposure and posture telemetry.
//!
//! [`ShodanSource`] queries the Shodan REST API for services exposed on authorized hosts and
//! CIDR ranges, converts matching banners into normalized [`Event`]
//! records, and checkpoints progress with deterministic cursors.
//!
//! This connector only reads posture and exposure metadata for operator-owned scope. It does
//! not modify targets or perform active exploitation.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aegis_contracts::common::{EntityKind, EntityRef, EventId, Severity, TimeRange};
use aegis_contracts::event::{self, Actor, Event, EventClass, EventSource, Outcome};
use aegis_contracts::source::{ConnectorInfo, EventBatch, EventStream, SourceConnector};
use aegis_contracts::{Error, Result};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use reqwest::header::{ACCEPT, HeaderMap, RETRY_AFTER};
use reqwest::{Response, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::check_configured_name;

/// The vendor name recorded in [`EventSource::vendor`].
pub const VENDOR: &str = "shodan";
/// The product name recorded in [`EventSource::product`].
pub const PRODUCT: &str = "shodan_api";
/// The default base URL of the Shodan REST API.
pub const DEFAULT_BASE_URL: &str = "https://api.shodan.io";
/// The default environment tier tag attached to normalized events.
pub const DEFAULT_ENVIRONMENT_TIER: &str = "production";
/// The normalized action name emitted for each observed exposed service.
pub const ACTION_SERVICE_OBSERVED: &str = "exposure.service_observed";

/// The largest HTTP response body accepted from the Shodan API (32 MiB).
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// The largest length of a single-line banner summary in event attributes.
const MAX_BANNER_SUMMARY_CHARS: usize = 256;

/// Attribute keys that this connector adds to the shared keys of
/// [`aegis_contracts::event::attr`].
pub mod attr {
    /// The IP address of the observed host.
    pub const IP: &str = "ip";
    /// The open network port number.
    pub const PORT: &str = "port";
    /// The transport protocol, for example `tcp` or `udp`.
    pub const TRANSPORT: &str = "transport";
    /// The detected service product name, for example `OpenSSH` or `nginx`.
    pub const PRODUCT: &str = "product";
    /// The detected service version string.
    pub const VERSION: &str = "version";
    /// A compact, single-line summary of the service banner.
    pub const BANNER_SUMMARY: &str = "banner_summary";
    /// Sorted list of CVE identifiers associated with the service.
    pub const CVES: &str = "cves";
    /// The operator environment tier tag, for example `production` or `staging`.
    pub const ENVIRONMENT_TIER: &str = "environment_tier";
    /// Hostnames observed for the IP address.
    pub const HOSTNAMES: &str = "hostnames";
    /// The organization name reported for the IP address.
    pub const ORG: &str = "org";
    /// The Autonomous System Number reported for the IP address.
    pub const ASN: &str = "asn";
}

/// The configuration of a [`ShodanSource`].
///
/// Provide the API key through `api_key_env` (preferred, so the secret is not stored in a
/// configuration file) or directly through `api_key`.
///
/// ```toml
/// name = "shodan-prod"
/// api_key_env = "AEGIS_SHODAN_API_KEY"
/// query = "net:203.0.113.0/24"
/// poll_interval = "5m"
/// environment_tier = "production"
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShodanConfig {
    /// The name of the connector instance. Events go to `aegis.events.{name}`.
    pub name: String,
    /// The base URL of the Shodan API. The default is `https://api.shodan.io`.
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// The Shodan API key. `Debug` does not print the secret value.
    #[serde(default)]
    pub api_key: Option<SecretString>,
    /// The name of the environment variable that holds the Shodan API key.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// The authorized-scope Shodan search filter (for example, `net:203.0.113.0/24`).
    pub query: String,
    /// The time between two live stream polls. The default is 5 minutes.
    #[serde(default = "default_poll_interval", with = "humantime_serde")]
    pub poll_interval: Duration,
    /// The time limit of one HTTP request. The default is 30 seconds.
    #[serde(default = "default_request_timeout", with = "humantime_serde")]
    pub request_timeout: Duration,
    /// The environment tier tag recorded on each event. The default is `production`.
    #[serde(default = "default_environment_tier")]
    pub environment_tier: String,
    /// The maximum number of Shodan search pages fetched per poll or backfill. The default
    /// is 10.
    #[serde(default = "default_max_pages")]
    pub max_pages: u32,
    /// An optional tenant identifier recorded in [`EventSource::tenant`].
    #[serde(default)]
    pub tenant: Option<String>,
}

fn default_base_url() -> String {
    DEFAULT_BASE_URL.to_owned()
}

fn default_poll_interval() -> Duration {
    Duration::from_secs(5 * 60)
}

fn default_request_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_environment_tier() -> String {
    DEFAULT_ENVIRONMENT_TIER.to_owned()
}

fn default_max_pages() -> u32 {
    10
}

impl ShodanConfig {
    /// Creates a configuration with default URL, timing, and tier settings.
    pub fn new(name: impl Into<String>, api_key: SecretString, query: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            base_url: default_base_url(),
            api_key: Some(api_key),
            api_key_env: None,
            query: query.into(),
            poll_interval: default_poll_interval(),
            request_timeout: default_request_timeout(),
            environment_tier: default_environment_tier(),
            max_pages: default_max_pages(),
            tenant: None,
        }
    }

    /// Checks the configuration and resolves the API key.
    fn validate(&self, environment: impl Fn(&str) -> Option<String>) -> Result<Settings> {
        let invalid =
            |problem: String| Error::Config(format!("shodan source {}: {problem}", self.name));
        check_configured_name(&self.name)?;

        let base_url = validate_base_url(&self.base_url)
            .map_err(|problem| invalid(format!("base_url {problem}")))?;

        let api_key =
            match (&self.api_key, &self.api_key_env) {
                (Some(_), Some(_)) => {
                    return Err(invalid("set api_key or api_key_env, not both".to_owned()));
                }
                (Some(secret), None) => secret.clone(),
                (None, Some(variable)) => environment(variable)
                    .map(SecretString::from)
                    .ok_or_else(|| {
                        invalid(format!("the environment variable {variable} is not set"))
                    })?,
                (None, None) => {
                    return Err(invalid("set api_key_env or api_key".to_owned()));
                }
            };
        if api_key.expose_secret().trim().is_empty() {
            return Err(invalid("the api_key is empty".to_owned()));
        }

        let query = self.query.trim();
        if query.is_empty() {
            return Err(invalid("query is empty".to_owned()));
        }

        let environment_tier = self.environment_tier.trim();
        if environment_tier.is_empty() {
            return Err(invalid("environment_tier is empty".to_owned()));
        }

        if self.poll_interval.is_zero() {
            return Err(invalid("poll_interval must be more than zero".to_owned()));
        }
        if self.request_timeout.is_zero() {
            return Err(invalid("request_timeout must be more than zero".to_owned()));
        }
        if self.max_pages == 0 {
            return Err(invalid("max_pages must be at least 1".to_owned()));
        }

        let tenant = self
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);

        Ok(Settings {
            name: self.name.clone(),
            base_url,
            api_key,
            query: query.to_owned(),
            poll_interval: self.poll_interval,
            request_timeout: self.request_timeout,
            environment_tier: environment_tier.to_owned(),
            max_pages: self.max_pages,
            tenant,
        })
    }
}

/// Validated runtime settings used by [`ShodanSource`].
#[derive(Debug, Clone)]
struct Settings {
    name: String,
    base_url: String,
    api_key: SecretString,
    query: String,
    poll_interval: Duration,
    request_timeout: Duration,
    environment_tier: String,
    max_pages: u32,
    tenant: Option<String>,
}

/// A raw HTTP response returned by a [`ShodanTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportResponse {
    /// The HTTP status code.
    pub status: u16,
    /// Optional `Retry-After` delay in seconds, parsed from response headers.
    pub retry_after_secs: Option<u64>,
    /// The response body bytes.
    pub body: Vec<u8>,
}

/// Injectable HTTP transport abstraction for [`ShodanSource`].
///
/// The default implementation uses `reqwest`. Unit tests can supply a mock implementation
/// to verify parsing, pagination, rate-limit handling, and empty batches without network I/O.
#[async_trait]
pub trait ShodanTransport: Send + Sync {
    /// Sends a `GET` request to `url` and returns the raw HTTP response.
    async fn get(&self, url: &str) -> Result<TransportResponse>;
}

/// Default [`ShodanTransport`] backed by `reqwest::Client`.
struct ReqwestShodanTransport {
    client: reqwest::Client,
    connector_name: String,
}

impl ReqwestShodanTransport {
    fn new(settings: &Settings) -> Result<Self> {
        let https_only = settings.base_url.starts_with("https://");
        let client = reqwest::Client::builder()
            .user_agent(concat!("aegis-ingest/", env!("CARGO_PKG_VERSION")))
            .timeout(settings.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(https_only)
            .build()
            .map_err(|error| {
                Error::other(
                    format!("shodan source {}: start the HTTP client", settings.name),
                    TransportBuildError(error.without_url().to_string()),
                )
            })?;
        Ok(Self {
            client,
            connector_name: settings.name.clone(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the HTTP client could not start: {0}")]
struct TransportBuildError(String);

#[derive(Debug, thiserror::Error)]
enum ProtocolError {
    #[error("the response body is larger than {0} bytes")]
    BodyTooLarge(usize),
    #[error("unexpected HTTP status {0}")]
    UnexpectedStatus(u16),
}

#[async_trait]
impl ShodanTransport for ReqwestShodanTransport {
    async fn get(&self, url: &str) -> Result<TransportResponse> {
        let operation = format!("shodan source {}: HTTP GET", self.connector_name);
        let response = self
            .client
            .get(url)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| map_reqwest_error(&operation, error))?;
        let status = response.status().as_u16();
        let retry_after_secs = parse_retry_after(response.headers(), Utc::now());
        let body = read_bounded_body(response, MAX_RESPONSE_BYTES, &operation).await?;
        Ok(TransportResponse {
            status,
            retry_after_secs,
            body,
        })
    }
}

/// The reason why a Shodan record cannot become a normalized [`Event`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NormalizeError {
    /// The record is not a JSON object.
    #[error("the record is not a JSON object")]
    NotAnObject,
    /// A required field is absent or empty.
    #[error("the record has no {0} field")]
    MissingField(&'static str),
    /// The `timestamp` field is not a valid ISO 8601 or RFC 3339 timestamp.
    #[error("the {0} field of the record is not a valid timestamp")]
    InvalidTime(&'static str),
}

impl From<NormalizeError> for Error {
    fn from(error: NormalizeError) -> Self {
        Self::Serialization(error.to_string())
    }
}

/// A source connector for Shodan exposure and posture monitoring.
///
/// `ShodanSource` reads Shodan search results for an operator-configured scope query and
/// emits normalized [`Event`] records containing IP, open port, transport, product and banner
/// summary, CVE list, and `environment_tier`.
pub struct ShodanSource {
    inner: Arc<Inner>,
}

struct Inner {
    settings: Settings,
    transport: Arc<dyn ShodanTransport>,
    event_source: EventSource,
    rejected: AtomicU64,
}

impl ShodanSource {
    /// Creates a [`ShodanSource`] using the default `reqwest` HTTP transport.
    ///
    /// This function validates configuration and resolves environment variables without
    /// sending network requests.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the configuration is invalid or the API key is missing.
    pub fn new(config: ShodanConfig) -> Result<Self> {
        let settings = config.validate(|name| std::env::var(name).ok())?;
        let transport: Arc<dyn ShodanTransport> = Arc::new(ReqwestShodanTransport::new(&settings)?);
        Ok(Self::from_validated(settings, transport))
    }

    /// Creates a [`ShodanSource`] with an injected [`ShodanTransport`].
    ///
    /// Use this constructor in unit tests to supply a mock transport with zero external
    /// network calls.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the configuration is invalid or the API key is missing.
    pub fn with_transport(
        config: ShodanConfig,
        transport: Arc<dyn ShodanTransport>,
    ) -> Result<Self> {
        let settings = config.validate(|name| std::env::var(name).ok())?;
        Ok(Self::from_validated(settings, transport))
    }

    fn from_validated(settings: Settings, transport: Arc<dyn ShodanTransport>) -> Self {
        let mut event_source = EventSource::new(settings.name.clone(), VENDOR, PRODUCT);
        if let Some(tenant) = &settings.tenant {
            event_source = event_source.with_tenant(tenant.clone());
        }
        Self {
            inner: Arc::new(Inner {
                settings,
                transport,
                event_source,
                rejected: AtomicU64::new(0),
            }),
        }
    }

    /// Returns the number of Shodan records that could not be normalized into events.
    #[must_use]
    pub fn rejected_records(&self) -> u64 {
        self.inner.rejected.load(Ordering::Relaxed)
    }
}

/// Deserialized response body from `GET /shodan/host/search`.
#[derive(Debug, Deserialize)]
struct SearchResponse {
    #[serde(default)]
    matches: Vec<Value>,
    #[serde(default)]
    total: u64,
}

/// Deterministic cursor for paginated [`SourceConnector::fetch`] calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchCursor {
    /// The 1-based Shodan search page to request next.
    page: u32,
    /// Total raw matches already consumed on earlier pages.
    seen_count: u64,
}

/// Deterministic cursor for [`SourceConnector::stream`] checkpointing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamCursor {
    /// The newest event timestamp already emitted.
    last_seen: DateTime<Utc>,
    /// Sorted event IDs already emitted at `last_seen`.
    #[serde(default)]
    seen_ids: Vec<String>,
}

impl StreamCursor {
    fn parse(cursor: &str) -> Result<Self> {
        let trimmed = cursor.trim();
        if let Ok(time) = DateTime::parse_from_rfc3339(trimmed) {
            return Ok(Self {
                last_seen: time.with_timezone(&Utc),
                seen_ids: Vec::new(),
            });
        }
        let mut parsed: Self = serde_json::from_str(trimmed).map_err(|_| {
            Error::InvalidInput(
                "the shodan stream cursor is not an RFC 3339 time or a JSON stream cursor"
                    .to_owned(),
            )
        })?;
        parsed.seen_ids.sort();
        parsed.seen_ids.dedup();
        Ok(parsed)
    }

    fn encode(&self) -> Result<String> {
        let mut canonical = self.clone();
        canonical.seen_ids.sort();
        canonical.seen_ids.dedup();
        Ok(serde_json::to_string(&canonical)?)
    }
}

impl Inner {
    fn api_info_url(&self) -> String {
        format!(
            "{}/api-info?key={}",
            self.settings.base_url,
            percent_encode(self.settings.api_key.expose_secret())
        )
    }

    fn search_url(&self, page: u32) -> String {
        format!(
            "{}/shodan/host/search?key={}&query={}&page={page}",
            self.settings.base_url,
            percent_encode(self.settings.api_key.expose_secret()),
            percent_encode(&self.settings.query),
        )
    }

    async fn fetch_search_page(&self, page: u32) -> Result<SearchResponse> {
        let operation = format!("shodan source {}: search page {page}", self.settings.name);
        let url = self.search_url(page);
        let response = self.transport.get(&url).await?;
        check_response_status(&operation, &response)?;
        serde_json::from_slice(&response.body).map_err(|error| {
            Error::Serialization(format!(
                "{operation}: the response is not valid JSON: {error}"
            ))
        })
    }

    fn normalize_matches(&self, matches: &[Value]) -> Vec<Event> {
        let mut events = Vec::with_capacity(matches.len());
        for record in matches {
            match normalize_banner(record, &self.event_source, &self.settings.environment_tier) {
                Ok(event) => events.push(event),
                Err(error) => {
                    self.rejected.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        connector = %self.settings.name,
                        error = %error,
                        "rejected a Shodan record that cannot become an event"
                    );
                }
            }
        }
        events
    }
}

/// Live polling state for [`ShodanSource::stream`].
struct StreamPoller {
    inner: Arc<Inner>,
    cursor: Option<StreamCursor>,
    wait_before_poll: bool,
}

impl StreamPoller {
    async fn next_batch(&mut self) -> Result<EventBatch> {
        if self.wait_before_poll {
            tokio::time::sleep(self.inner.settings.poll_interval).await;
        }
        self.wait_before_poll = true;

        let mut raw_events = Vec::new();
        let mut seen_count = 0_u64;
        for page in 1..=self.inner.settings.max_pages {
            let response = self.inner.fetch_search_page(page).await?;
            let page_len = u64::try_from(response.matches.len()).unwrap_or(u64::MAX);
            raw_events.extend(self.inner.normalize_matches(&response.matches));
            seen_count = seen_count.saturating_add(page_len);
            if response.matches.is_empty() || seen_count >= response.total {
                break;
            }
        }

        let mut seen_in_poll = HashSet::new();
        let mut fresh = Vec::new();
        for event in raw_events {
            let id_text = event.id.to_string();
            if !seen_in_poll.insert(id_text.clone()) {
                continue;
            }
            if let Some(previous) = &self.cursor {
                if event.time < previous.last_seen {
                    continue;
                }
                if event.time == previous.last_seen
                    && previous.seen_ids.binary_search(&id_text).is_ok()
                {
                    continue;
                }
            }
            fresh.push(event);
        }

        fresh.sort_by(|left, right| {
            left.time
                .cmp(&right.time)
                .then_with(|| left.id.cmp(&right.id))
        });

        if let Some(newest_time) = fresh.last().map(|event| event.time) {
            let mut seen_ids: Vec<String> = match &self.cursor {
                Some(previous) if previous.last_seen == newest_time => previous.seen_ids.clone(),
                _ => Vec::new(),
            };
            for event in &fresh {
                if event.time == newest_time {
                    seen_ids.push(event.id.to_string());
                }
            }
            seen_ids.sort();
            seen_ids.dedup();
            self.cursor = Some(StreamCursor {
                last_seen: newest_time,
                seen_ids,
            });
        }

        let next_cursor = self.cursor.as_ref().map(StreamCursor::encode).transpose()?;

        Ok(EventBatch {
            events: fresh,
            next_cursor,
        })
    }
}

#[async_trait]
impl SourceConnector for ShodanSource {
    fn info(&self) -> ConnectorInfo {
        ConnectorInfo {
            name: self.inner.settings.name.clone(),
            vendor: VENDOR.to_owned(),
            product: PRODUCT.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    async fn check(&self) -> Result<()> {
        let operation = format!("shodan source {}: check api-info", self.inner.settings.name);
        let url = self.inner.api_info_url();
        let response = self.inner.transport.get(&url).await?;
        check_response_status(&operation, &response)?;
        let value: Value = serde_json::from_slice(&response.body).map_err(|error| {
            Error::Serialization(format!(
                "{operation}: the response is not valid JSON: {error}"
            ))
        })?;
        if !value.is_object() {
            return Err(Error::Serialization(format!(
                "{operation}: the response is not a JSON object"
            )));
        }
        Ok(())
    }

    async fn stream(&self, cursor: Option<String>) -> Result<EventStream> {
        let parsed_cursor = cursor.as_deref().map(StreamCursor::parse).transpose()?;
        let poller = StreamPoller {
            inner: self.inner.clone(),
            cursor: parsed_cursor,
            wait_before_poll: false,
        };
        Ok(Box::pin(futures::stream::unfold(
            poller,
            |mut poller| async move { Some((poller.next_batch().await, poller)) },
        )))
    }

    async fn fetch(&self, range: TimeRange, cursor: Option<String>) -> Result<EventBatch> {
        if range.start >= range.end {
            return Ok(EventBatch {
                events: Vec::new(),
                next_cursor: None,
            });
        }

        let position = match cursor.as_deref() {
            Some(text) => {
                let parsed: FetchCursor = serde_json::from_str(text).map_err(|_| {
                    Error::InvalidInput("the shodan fetch cursor is not valid".to_owned())
                })?;
                if parsed.page == 0 {
                    return Err(Error::InvalidInput(
                        "the shodan fetch cursor page must be at least 1".to_owned(),
                    ));
                }
                parsed
            }
            None => FetchCursor {
                page: 1,
                seen_count: 0,
            },
        };

        let response = self.inner.fetch_search_page(position.page).await?;
        let match_count = u64::try_from(response.matches.len()).unwrap_or(u64::MAX);
        let new_seen = position.seen_count.saturating_add(match_count);

        let mut events: Vec<Event> = self
            .inner
            .normalize_matches(&response.matches)
            .into_iter()
            .filter(|event| range.contains(event.time))
            .collect();
        events.sort_by(|left, right| {
            left.time
                .cmp(&right.time)
                .then_with(|| left.id.cmp(&right.id))
        });

        let has_more = !response.matches.is_empty()
            && new_seen < response.total
            && position.page < self.inner.settings.max_pages;

        let next_cursor = if has_more {
            let next = FetchCursor {
                page: position.page + 1,
                seen_count: new_seen,
            };
            Some(serde_json::to_string(&next)?)
        } else {
            None
        };

        Ok(EventBatch {
            events,
            next_cursor,
        })
    }
}

/// Converts a single Shodan banner or search-match JSON object into a normalized [`Event`].
///
/// The resulting event records the host IP, open port, transport protocol, product/version,
/// compact banner summary, sorted CVE list, and `environment_tier` in `Event::attributes`.
///
/// # Errors
///
/// Returns [`NormalizeError`] if `record` is not a JSON object, lacks `ip_str` or `port`,
/// or has an invalid `timestamp`.
pub fn normalize_banner(
    record: &Value,
    source: &EventSource,
    environment_tier: &str,
) -> std::result::Result<Event, NormalizeError> {
    let fields = record.as_object().ok_or(NormalizeError::NotAnObject)?;
    let ip_str = text(fields, "ip_str").ok_or(NormalizeError::MissingField("ip_str"))?;
    let port = fields
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(NormalizeError::MissingField("port"))?;
    let time_raw = text(fields, "timestamp").ok_or(NormalizeError::MissingField("timestamp"))?;
    let time = parse_shodan_timestamp(time_raw).ok_or(NormalizeError::InvalidTime("timestamp"))?;

    let transport = text(fields, "transport")
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "tcp".to_owned());

    let hostnames = string_array(fields, "hostnames");
    let product = text(fields, "product");
    let version = text(fields, "version");
    let banner_raw = text(fields, "data");
    let banner_summary = banner_raw.map(summarize_banner);
    let (cves, max_cvss) = extract_cves(fields.get("vulns"));

    let mut actor = Actor::new(EntityKind::Host, ip_str);
    if let Ok(ip) = ip_str.parse::<IpAddr>() {
        actor = actor.with_ip(ip);
    }
    if let Some(first_host) = hostnames.first() {
        actor = actor.with_name(first_host.clone());
    }
    if let Some(tenant) = &source.tenant {
        actor = actor.with_tenant(tenant.clone());
    }

    let target = EntityRef::new(EntityKind::IpAddress, ip_str);
    let severity = severity_from_vulns(&cves, max_cvss);
    let hash_hint = fields
        .get("hash")
        .map(Value::to_string)
        .or_else(|| banner_summary.clone())
        .unwrap_or_default();
    let id = deterministic_event_id(source, ip_str, port, &transport, time, &hash_hint);

    let mut event = Event::new(
        time,
        source.clone(),
        EventClass::DetectionFinding,
        ACTION_SERVICE_OBSERVED,
        actor,
    )
    .with_id(id)
    .with_outcome(Outcome::Success)
    .with_severity(severity)
    .with_target(target);

    let attributes = &mut event.attributes;
    attributes.insert(attr::IP.to_owned(), Value::String(ip_str.to_owned()));
    attributes.insert(
        event::attr::DESTINATION_IP.to_owned(),
        Value::String(ip_str.to_owned()),
    );
    attributes.insert(attr::PORT.to_owned(), Value::from(port));
    attributes.insert(event::attr::DESTINATION_PORT.to_owned(), Value::from(port));
    attributes.insert(attr::TRANSPORT.to_owned(), Value::String(transport));
    if let Some(product) = product {
        attributes.insert(attr::PRODUCT.to_owned(), Value::String(product.to_owned()));
    }
    if let Some(version) = version {
        attributes.insert(attr::VERSION.to_owned(), Value::String(version.to_owned()));
    }
    if let Some(summary) = banner_summary {
        attributes.insert(attr::BANNER_SUMMARY.to_owned(), Value::String(summary));
    }
    attributes.insert(
        attr::CVES.to_owned(),
        Value::Array(cves.into_iter().map(Value::String).collect()),
    );
    attributes.insert(
        attr::ENVIRONMENT_TIER.to_owned(),
        Value::String(environment_tier.to_owned()),
    );
    if !hostnames.is_empty() {
        attributes.insert(
            attr::HOSTNAMES.to_owned(),
            Value::Array(hostnames.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(org) = text(fields, "org") {
        attributes.insert(attr::ORG.to_owned(), Value::String(org.to_owned()));
    }
    if let Some(asn) = text(fields, "asn") {
        attributes.insert(attr::ASN.to_owned(), Value::String(asn.to_owned()));
    }
    if let Some(location) = fields.get("location").and_then(Value::as_object) {
        if let Some(country) = text(location, "country_code") {
            attributes.insert(
                event::attr::COUNTRY.to_owned(),
                Value::String(country.to_ascii_uppercase()),
            );
        }
        if let Some(city) = text(location, "city") {
            attributes.insert(event::attr::CITY.to_owned(), Value::String(city.to_owned()));
        }
        if let (Some(lat), Some(lon)) = (
            location.get("latitude").and_then(Value::as_f64),
            location.get("longitude").and_then(Value::as_f64),
        ) {
            attributes.insert(event::attr::LATITUDE.to_owned(), Value::from(lat));
            attributes.insert(event::attr::LONGITUDE.to_owned(), Value::from(lon));
        }
    }

    event.raw = Some(record.clone());
    Ok(event)
}

/// Converts a Shodan `/shodan/host/{ip}` JSON payload into normalized [`Event`] records.
///
/// Each banner entry in the top-level `data` array inherits top-level `ip_str`, `org`,
/// `asn`, and `hostnames` if omitted on the banner itself.
///
/// # Errors
///
/// Returns [`NormalizeError`] if `payload` is not a JSON object or any banner entry fails
/// normalization.
pub fn normalize_host_payload(
    payload: &Value,
    source: &EventSource,
    environment_tier: &str,
) -> std::result::Result<Vec<Event>, NormalizeError> {
    let root = payload.as_object().ok_or(NormalizeError::NotAnObject)?;
    let banners = root
        .get("data")
        .and_then(Value::as_array)
        .ok_or(NormalizeError::MissingField("data"))?;

    let mut events = Vec::with_capacity(banners.len());
    for entry in banners {
        let Some(banner_obj) = entry.as_object() else {
            return Err(NormalizeError::NotAnObject);
        };
        let mut merged = banner_obj.clone();
        for inherited in ["ip_str", "org", "asn", "hostnames"] {
            if !merged.contains_key(inherited)
                && let Some(value) = root.get(inherited)
            {
                merged.insert(inherited.to_owned(), value.clone());
            }
        }
        events.push(normalize_banner(
            &Value::Object(merged),
            source,
            environment_tier,
        )?);
    }
    events.sort_by(|left, right| {
        left.time
            .cmp(&right.time)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(events)
}

/// Parses a Shodan timestamp (RFC 3339 or naive UTC ISO 8601).
fn parse_shodan_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(parsed) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(parsed.with_timezone(&Utc));
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, format) {
            return Some(naive.and_utc());
        }
    }
    None
}

/// Extracts sorted, deduplicated CVE identifiers and the highest CVSS score if present.
fn extract_cves(value: Option<&Value>) -> (Vec<String>, Option<f64>) {
    let mut cves = BTreeSet::new();
    let mut max_cvss: Option<f64> = None;

    match value {
        Some(Value::Object(map)) => {
            for (cve_id, detail) in map {
                let normalized = cve_id.trim().to_ascii_uppercase();
                if !normalized.is_empty() {
                    cves.insert(normalized);
                }
                if let Some(score) = detail.get("cvss").and_then(parse_f64) {
                    max_cvss = Some(max_cvss.map_or(score, |current| current.max(score)));
                }
            }
        }
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(cve_id) = item.as_str() {
                    let normalized = cve_id.trim().to_ascii_uppercase();
                    if !normalized.is_empty() {
                        cves.insert(normalized);
                    }
                }
            }
        }
        _ => {}
    }

    (cves.into_iter().collect(), max_cvss)
}

fn parse_f64(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| {
        value
            .as_str()
            .and_then(|text| text.trim().parse::<f64>().ok())
    })
}

fn severity_from_vulns(cves: &[String], max_cvss: Option<f64>) -> Severity {
    if cves.is_empty() {
        return Severity::Informational;
    }
    match max_cvss {
        Some(score) if score >= 9.0 => Severity::Critical,
        Some(score) if score >= 7.0 => Severity::High,
        Some(score) if score >= 4.0 => Severity::Medium,
        Some(_) => Severity::Low,
        None => Severity::High,
    }
}

/// Produces a single-line, length-bounded summary of a raw service banner.
fn summarize_banner(banner: &str) -> String {
    let collapsed: String = banner.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let prefix: String = chars.by_ref().take(MAX_BANNER_SUMMARY_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    fields
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn string_array(fields: &Map<String, Value>, key: &str) -> Vec<String> {
    fields
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Builds a deterministic version 7 UUID for a Shodan observation.
fn deterministic_event_id(
    source: &EventSource,
    ip_str: &str,
    port: u16,
    transport: &str,
    time: DateTime<Utc>,
    hash_hint: &str,
) -> EventId {
    let mut digest = Sha256::new();
    let port_text = port.to_string();
    let time_text = time.to_rfc3339();
    for part in [
        source.tenant.as_deref().unwrap_or(&source.connector),
        ip_str,
        &port_text,
        transport,
        &time_text,
        hash_hint,
    ] {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    let digest = digest.finalize();
    let mut bits = [0_u8; 10];
    for (bit, byte) in bits.iter_mut().zip(digest.iter()) {
        *bit = *byte;
    }
    let milliseconds = u64::try_from(time.timestamp_millis()).unwrap_or(0);
    EventId(uuid::Builder::from_unix_timestamp_millis(milliseconds, &bits).into_uuid())
}

/// Maps non-200 HTTP responses from Shodan into contract [`Error`] variants.
fn check_response_status(operation: &str, response: &TransportResponse) -> Result<()> {
    if response.status == StatusCode::OK.as_u16() {
        return Ok(());
    }
    let status = StatusCode::from_u16(response.status).ok();
    match status {
        Some(StatusCode::TOO_MANY_REQUESTS) => {
            let detail = response.retry_after_secs.map_or_else(
                || "HTTP 429".to_owned(),
                |secs| format!("HTTP 429 (retry after {secs} s)"),
            );
            Err(Error::RateLimited(format!(
                "{operation}: Shodan API limited the request rate ({detail})"
            )))
        }
        Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
            Err(Error::Unauthorized(format!(
                "{operation}: Shodan API rejected the API key (HTTP {})",
                response.status
            )))
        }
        Some(StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
            Err(Error::InvalidInput(format!(
                "{operation}: Shodan API rejected the query (HTTP {})",
                response.status
            )))
        }
        Some(StatusCode::NOT_FOUND) => Err(Error::NotFound(format!(
            "{operation}: endpoint not found (HTTP 404)"
        ))),
        Some(StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT) => {
            Err(Error::Timeout(format!(
                "{operation}: Shodan API timed out (HTTP {})",
                response.status
            )))
        }
        Some(code) if code.is_server_error() => Err(Error::Unavailable(format!(
            "{operation}: Shodan API is unavailable (HTTP {})",
            response.status
        ))),
        Some(code) if code.is_redirection() => Err(Error::Config(format!(
            "{operation}: Shodan API sent a redirect; check base_url (HTTP {})",
            response.status
        ))),
        _ => Err(Error::other(
            operation,
            ProtocolError::UnexpectedStatus(response.status),
        )),
    }
}

/// Validates a base URL: HTTPS required, except loopback HTTP for local tests.
fn validate_base_url(text: &str) -> std::result::Result<String, String> {
    let url = Url::parse(text.trim()).map_err(|error| format!("is not a valid URL: {error}"))?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("must not have a query or a fragment".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not have a user name or a password".to_owned());
    }
    let Some(host) = url.host_str() else {
        return Err("must have a host".to_owned());
    };
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(host) => {}
        "http" => return Err("must use https (http is only for a loopback address)".to_owned()),
        _ => return Err("must use https".to_owned()),
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

async fn read_bounded_body(
    mut response: Response,
    limit: usize,
    operation: &str,
) -> Result<Vec<u8>> {
    let too_large = || Error::other(operation, ProtocolError::BodyTooLarge(limit));
    if response
        .content_length()
        .is_some_and(|length| usize::try_from(length).map_or(true, |length| length > limit))
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| map_reqwest_error(operation, error))?
    {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn map_reqwest_error(operation: &str, error: reqwest::Error) -> Error {
    let error = error.without_url();
    if error.is_timeout() {
        Error::Timeout(format!("{operation}: the request did not complete in time"))
    } else if error.is_connect() {
        Error::Unavailable(format!("{operation}: could not connect: {error}"))
    } else {
        Error::Unavailable(format!("{operation}: {error}"))
    }
}

fn parse_retry_after(headers: &HeaderMap, now: DateTime<Utc>) -> Option<u64> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(seconds);
    }
    let date = DateTime::parse_from_rfc2822(value).ok()?;
    let delta = date.with_timezone(&Utc).signed_duration_since(now);
    u64::try_from(delta.num_seconds().max(0)).ok()
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use chrono::TimeZone;
    use futures::StreamExt;
    use serde_json::json;

    use super::*;

    struct MockTransport {
        responses: Mutex<VecDeque<Result<TransportResponse>>>,
        requests: Mutex<Vec<String>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Result<TransportResponse>>) -> Self {
            Self {
                responses: Mutex::new(VecDeque::from(responses)),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn recorded_requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ShodanTransport for MockTransport {
        async fn get(&self, url: &str) -> Result<TransportResponse> {
            self.requests.lock().unwrap().push(url.to_owned());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Err(Error::Unavailable(
                        "mock transport has no queued response".to_owned(),
                    ))
                })
        }
    }

    fn ok_json(value: &Value) -> Result<TransportResponse> {
        Ok(TransportResponse {
            status: 200,
            retry_after_secs: None,
            body: serde_json::to_vec(value).unwrap(),
        })
    }

    fn test_config() -> ShodanConfig {
        let mut config = ShodanConfig::new(
            "shodan-prod",
            SecretString::from("test-api-key"),
            "net:203.0.113.0/24",
        );
        config.environment_tier = "production".to_owned();
        config.poll_interval = Duration::from_millis(10);
        config
    }

    fn sample_match(ip: &str, port: u16, timestamp: &str) -> Value {
        json!({
            "ip_str": ip,
            "port": port,
            "transport": "tcp",
            "timestamp": timestamp,
            "product": "OpenSSH",
            "version": "9.6p1",
            "data": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\nKey-Type: ssh-ed25519",
            "hostnames": ["edge-01.example.test"],
            "org": "Example Corp",
            "asn": "AS64512",
            "hash": 123456789,
            "location": {
                "country_code": "us",
                "city": "New York",
                "latitude": 40.7128,
                "longitude": -74.0060
            },
            "vulns": {
                "CVE-2024-6387": { "cvss": 8.1, "verified": false },
                "CVE-2023-48795": { "cvss": 5.9, "verified": true }
            }
        })
    }

    #[test]
    fn config_deserializes_toml_with_defaults() {
        let config: ShodanConfig = toml::from_str(
            r#"
            name = "shodan-edge"
            api_key_env = "AEGIS_SHODAN_API_KEY"
            query = "net:198.51.100.0/24"
            "#,
        )
        .unwrap();

        assert_eq!(config.name, "shodan-edge");
        assert_eq!(config.base_url, DEFAULT_BASE_URL);
        assert_eq!(config.api_key_env.as_deref(), Some("AEGIS_SHODAN_API_KEY"));
        assert_eq!(config.query, "net:198.51.100.0/24");
        assert_eq!(config.poll_interval, Duration::from_secs(300));
        assert_eq!(config.request_timeout, Duration::from_secs(30));
        assert_eq!(config.environment_tier, "production");
        assert_eq!(config.max_pages, 10);

        let settings = config
            .validate(|key| (key == "AEGIS_SHODAN_API_KEY").then(|| "secret-from-env".to_owned()))
            .unwrap();
        assert_eq!(settings.api_key.expose_secret(), "secret-from-env");
    }

    #[test]
    fn config_rejects_invalid_settings() {
        let mut no_key = test_config();
        no_key.api_key = None;
        assert!(matches!(no_key.validate(|_| None), Err(Error::Config(_))));

        let mut both_keys = test_config();
        both_keys.api_key_env = Some("ENV_KEY".to_owned());
        assert!(matches!(
            both_keys.validate(|_| Some("x".to_owned())),
            Err(Error::Config(_))
        ));

        let mut plain_http = test_config();
        plain_http.base_url = "http://api.shodan.io".to_owned();
        assert!(matches!(
            plain_http.validate(|_| None),
            Err(Error::Config(_))
        ));

        let mut loopback_http = test_config();
        loopback_http.base_url = "http://127.0.0.1:8080/".to_owned();
        assert_eq!(
            loopback_http.validate(|_| None).unwrap().base_url,
            "http://127.0.0.1:8080"
        );

        let mut empty_query = test_config();
        empty_query.query = "   ".to_owned();
        assert!(matches!(
            empty_query.validate(|_| None),
            Err(Error::Config(_))
        ));

        let mut empty_tier = test_config();
        empty_tier.environment_tier = String::new();
        assert!(matches!(
            empty_tier.validate(|_| None),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn normalize_banner_maps_fields_cves_and_deterministic_id() {
        let source = EventSource::new("shodan-prod", VENDOR, PRODUCT);
        let record = sample_match("203.0.113.10", 22, "2026-11-03T09:10:31.123456");

        let event_a = normalize_banner(&record, &source, "production").unwrap();
        let event_b = normalize_banner(&record, &source, "production").unwrap();

        assert_eq!(event_a.id, event_b.id);
        assert_eq!(event_a.class, EventClass::DetectionFinding);
        assert_eq!(event_a.action, ACTION_SERVICE_OBSERVED);
        assert_eq!(event_a.severity, Severity::High);
        assert_eq!(event_a.actor.kind, EntityKind::Host);
        assert_eq!(event_a.actor.id, "203.0.113.10");
        assert_eq!(event_a.actor.name.as_deref(), Some("edge-01.example.test"));
        assert_eq!(event_a.attribute_str(attr::IP), Some("203.0.113.10"));
        assert_eq!(
            event_a.attributes.get(attr::PORT),
            Some(&Value::from(22_u16))
        );
        assert_eq!(event_a.attribute_str(attr::TRANSPORT), Some("tcp"));
        assert_eq!(event_a.attribute_str(attr::PRODUCT), Some("OpenSSH"));
        assert_eq!(event_a.attribute_str(attr::VERSION), Some("9.6p1"));
        assert_eq!(
            event_a.attribute_str(attr::BANNER_SUMMARY),
            Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13 Key-Type: ssh-ed25519")
        );
        assert_eq!(
            event_a.attributes.get(attr::CVES),
            Some(&json!(["CVE-2023-48795", "CVE-2024-6387"]))
        );
        assert_eq!(
            event_a.attribute_str(attr::ENVIRONMENT_TIER),
            Some("production")
        );
        assert_eq!(event_a.attribute_str(event::attr::COUNTRY), Some("US"));
        assert_eq!(event_a.attribute_str(event::attr::CITY), Some("New York"));
    }

    #[test]
    fn normalize_host_payload_inherits_top_level_fields() {
        let source = EventSource::new("shodan-staging", VENDOR, PRODUCT);
        let payload = json!({
            "ip_str": "198.51.100.42",
            "org": "Example Staging",
            "asn": "AS64513",
            "hostnames": ["staging.example.test"],
            "data": [
                {
                    "port": 443,
                    "transport": "tcp",
                    "timestamp": "2026-11-03T10:00:00Z",
                    "product": "nginx",
                    "data": "HTTP/1.1 200 OK\r\nServer: nginx",
                    "vulns": ["CVE-2024-0001"]
                }
            ]
        });

        let events = normalize_host_payload(&payload, &source, "staging").unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].attribute_str(attr::IP), Some("198.51.100.42"));
        assert_eq!(
            events[0].attribute_str(attr::ENVIRONMENT_TIER),
            Some("staging")
        );
        assert_eq!(
            events[0].attributes.get(attr::CVES),
            Some(&json!(["CVE-2024-0001"]))
        );
        assert_eq!(events[0].severity, Severity::High);
    }

    #[tokio::test]
    async fn fetch_paginates_deterministically_and_filters_time_range() {
        let page1 = json!({
            "total": 2,
            "matches": [
                sample_match("203.0.113.10", 22, "2026-11-03T09:10:00Z")
            ]
        });
        let page2 = json!({
            "total": 2,
            "matches": [
                sample_match("203.0.113.11", 443, "2026-11-03T09:20:00Z")
            ]
        });
        let transport = Arc::new(MockTransport::new(vec![ok_json(&page1), ok_json(&page2)]));
        let source = ShodanSource::with_transport(test_config(), transport.clone()).unwrap();

        let range = TimeRange {
            start: Utc.with_ymd_and_hms(2026, 11, 3, 9, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 11, 3, 10, 0, 0).unwrap(),
        };

        let first = source.fetch(range, None).await.unwrap();
        assert_eq!(first.events.len(), 1);
        assert_eq!(
            first.events[0].attribute_str(attr::IP),
            Some("203.0.113.10")
        );
        assert_eq!(
            first.next_cursor.as_deref(),
            Some(r#"{"page":2,"seen_count":1}"#)
        );

        let second = source.fetch(range, first.next_cursor).await.unwrap();
        assert_eq!(second.events.len(), 1);
        assert_eq!(
            second.events[0].attribute_str(attr::IP),
            Some("203.0.113.11")
        );
        assert_eq!(second.next_cursor, None);

        let requests = transport.recorded_requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].contains("page=1"));
        assert!(requests[1].contains("page=2"));
    }

    #[tokio::test]
    async fn fetch_handles_empty_batches() {
        let empty = json!({ "total": 0, "matches": [] });
        let transport = Arc::new(MockTransport::new(vec![ok_json(&empty)]));
        let source = ShodanSource::with_transport(test_config(), transport).unwrap();

        let range = TimeRange {
            start: Utc.with_ymd_and_hms(2026, 11, 3, 9, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 11, 3, 10, 0, 0).unwrap(),
        };

        let batch = source.fetch(range, None).await.unwrap();
        assert!(batch.events.is_empty());
        assert_eq!(batch.next_cursor, None);
    }

    #[tokio::test]
    async fn rate_limit_and_server_errors_are_retryable() {
        let transport = Arc::new(MockTransport::new(vec![
            Ok(TransportResponse {
                status: 429,
                retry_after_secs: Some(60),
                body: b"{\"error\":\"Rate limit reached\"}".to_vec(),
            }),
            Ok(TransportResponse {
                status: 503,
                retry_after_secs: None,
                body: b"service unavailable".to_vec(),
            }),
            Ok(TransportResponse {
                status: 401,
                retry_after_secs: None,
                body: b"{\"error\":\"Invalid API key\"}".to_vec(),
            }),
        ]));
        let source = ShodanSource::with_transport(test_config(), transport).unwrap();

        let range = TimeRange {
            start: Utc.with_ymd_and_hms(2026, 11, 3, 9, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 11, 3, 10, 0, 0).unwrap(),
        };

        let rate_err = source.fetch(range, None).await.unwrap_err();
        assert!(matches!(rate_err, Error::RateLimited(_)));
        assert!(rate_err.is_retryable());

        let unavailable_err = source.fetch(range, None).await.unwrap_err();
        assert!(matches!(unavailable_err, Error::Unavailable(_)));
        assert!(unavailable_err.is_retryable());

        let auth_err = source.check().await.unwrap_err();
        assert!(matches!(auth_err, Error::Unauthorized(_)));
        assert!(!auth_err.is_retryable());
    }

    #[tokio::test]
    async fn stream_checkpoints_and_deduplicates_across_restarts() {
        let poll1 = json!({
            "total": 1,
            "matches": [
                sample_match("203.0.113.10", 22, "2026-11-03T09:10:00Z")
            ]
        });
        let poll2 = json!({
            "total": 2,
            "matches": [
                sample_match("203.0.113.10", 22, "2026-11-03T09:10:00Z"),
                sample_match("203.0.113.12", 80, "2026-11-03T09:15:00Z")
            ]
        });
        let poll3 = json!({
            "total": 0,
            "matches": []
        });

        let transport = Arc::new(MockTransport::new(vec![
            ok_json(&poll1),
            ok_json(&poll2),
            ok_json(&poll3),
        ]));
        let source = ShodanSource::with_transport(test_config(), transport).unwrap();

        let mut stream1 = source.stream(None).await.unwrap();
        let batch1 = stream1.next().await.unwrap().unwrap();
        assert_eq!(batch1.events.len(), 1);
        assert_eq!(
            batch1.events[0].attribute_str(attr::IP),
            Some("203.0.113.10")
        );
        let saved_cursor = batch1.next_cursor.clone().unwrap();

        // Simulate restart with the saved deterministic cursor.
        let mut stream2 = source.stream(Some(saved_cursor)).await.unwrap();
        let batch2 = stream2.next().await.unwrap().unwrap();
        assert_eq!(batch2.events.len(), 1);
        assert_eq!(
            batch2.events[0].attribute_str(attr::IP),
            Some("203.0.113.12")
        );
        let cursor2 = batch2.next_cursor.clone().unwrap();

        // Empty poll keeps the previous deterministic cursor.
        let batch3 = stream2.next().await.unwrap().unwrap();
        assert!(batch3.events.is_empty());
        assert_eq!(batch3.next_cursor, Some(cursor2));
    }

    #[tokio::test]
    async fn check_succeeds_with_valid_api_info_payload() {
        let info_body = json!({
            "query_credits": 100,
            "scan_credits": 100,
            "plan": "dev"
        });
        let transport = Arc::new(MockTransport::new(vec![ok_json(&info_body)]));
        let source = ShodanSource::with_transport(test_config(), transport.clone()).unwrap();

        source.check().await.unwrap();
        let requests = transport.recorded_requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("/api-info?key="));
    }
}
