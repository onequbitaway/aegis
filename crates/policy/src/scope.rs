//! Signed scope manifests for authorized active security operations.
//!
//! A [`ScopeManifest`] defines the exact targets, environment tier, rate budget, and time
//! window that an operator authorizes for active jobs. Every manifest can be canonically
//! hashed with SHA-256 and signed with HMAC-SHA256 so that tampered or expired manifests
//! fail closed before policy evaluation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aegis_contracts::common::{EntityKind, EntityRef};
use aegis_contracts::error::{Error, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

const CANONICAL_DOMAIN: &[u8] = b"aegis.scope_manifest.v1";
const HMAC_BLOCK_SIZE: usize = 64;

/// The deployment tier of an authorized scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentTier {
    /// Production environment. Active jobs require human approval.
    Prod,
    /// Staging or pre-production environment.
    Staging,
    /// Isolated cyber range or lab environment.
    Range,
}

impl EnvironmentTier {
    /// Returns the canonical snake_case name of this tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prod => "prod",
            Self::Staging => "staging",
            Self::Range => "range",
        }
    }
}

/// Request rate and concurrency limits for active jobs in a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RateBudget {
    /// Maximum number of requests permitted per minute.
    pub max_requests_per_minute: u32,
    /// Maximum number of concurrent active jobs permitted.
    pub max_concurrency: u32,
}

impl RateBudget {
    /// Creates a new rate budget.
    #[must_use]
    pub const fn new(max_requests_per_minute: u32, max_concurrency: u32) -> Self {
        Self {
            max_requests_per_minute,
            max_concurrency,
        }
    }

    /// Returns `true` if both limits are greater than zero.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.max_requests_per_minute > 0 && self.max_concurrency > 0
    }

    /// Returns `true` if the requested rate and concurrency fit within this budget.
    #[must_use]
    pub const fn allows(&self, requests_per_minute: u32, concurrency: u32) -> bool {
        self.is_valid()
            && requests_per_minute > 0
            && concurrency > 0
            && requests_per_minute <= self.max_requests_per_minute
            && concurrency <= self.max_concurrency
    }
}

/// The targets authorized for active security operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeTarget {
    /// Allowed IPv4 or IPv6 CIDR ranges, for example `"10.20.0.0/16"` or `"2001:db8::/32"`.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Allowed DNS domains. Supports exact names and wildcard prefixes such as `"*.staging.example.com"`.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Allowed source repositories, for example `"acme/service"` or `"acme/*"`.
    #[serde(default)]
    pub repos: Vec<String>,
    /// Allowed identities such as users, service principals, or account identifiers.
    #[serde(default)]
    pub identities: Vec<String>,
}

impl ScopeTarget {
    /// Returns `true` if no target entries are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
            && self.domains.is_empty()
            && self.repos.is_empty()
            && self.identities.is_empty()
    }

    /// Returns `true` if `ip` belongs to at least one authorized CIDR range.
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.cidrs
            .iter()
            .any(|cidr| parse_cidr(cidr).is_some_and(|parsed| parsed.contains(ip)))
    }

    /// Returns `true` if `value` parses as an IP address inside an authorized CIDR range.
    #[must_use]
    pub fn matches_ip_str(&self, value: &str) -> bool {
        value
            .trim()
            .parse::<IpAddr>()
            .ok()
            .is_some_and(|ip| self.matches_ip(ip))
    }

    /// Returns `true` if `domain` matches an authorized exact or wildcard domain entry.
    #[must_use]
    pub fn matches_domain(&self, domain: &str) -> bool {
        let Some(candidate) = normalize_domain(domain) else {
            return false;
        };
        self.domains
            .iter()
            .any(|entry| domain_entry_matches(entry, &candidate))
    }

    /// Returns `true` if `repo` matches an authorized repository entry.
    #[must_use]
    pub fn matches_repo(&self, repo: &str) -> bool {
        let Some(candidate) = normalize_repo(repo) else {
            return false;
        };
        self.repos
            .iter()
            .any(|entry| repo_entry_matches(entry, &candidate))
    }

    /// Returns `true` if `identity` matches an authorized identity entry.
    #[must_use]
    pub fn matches_identity(&self, identity: &str) -> bool {
        let candidate = identity.trim();
        if candidate.is_empty() {
            return false;
        }
        self.identities.iter().any(|entry| {
            let trimmed = entry.trim();
            !trimmed.is_empty() && trimmed.eq_ignore_ascii_case(candidate)
        })
    }

    /// Returns `true` if `entity` matches the target list for its [`EntityKind`].
    #[must_use]
    pub fn matches_entity(&self, entity: &EntityRef) -> bool {
        match entity.kind {
            EntityKind::IpAddress => self.matches_ip_str(&entity.id),
            EntityKind::Domain => self.matches_domain(&entity.id),
            EntityKind::Host => self.matches_ip_str(&entity.id) || self.matches_domain(&entity.id),
            EntityKind::User
            | EntityKind::ServicePrincipal
            | EntityKind::Application
            | EntityKind::Tenant
            | EntityKind::Role
            | EntityKind::Device
            | EntityKind::Session
            | EntityKind::Secret => self.matches_identity(&entity.id),
            EntityKind::Resource | EntityKind::Other => {
                self.matches_repo(&entity.id)
                    || self.matches_domain(&entity.id)
                    || self.matches_ip_str(&entity.id)
                    || self.matches_identity(&entity.id)
            }
        }
    }

    /// Returns `true` if `value` matches any authorized CIDR, domain, repo, or identity.
    #[must_use]
    pub fn matches_any(&self, value: &str) -> bool {
        self.matches_ip_str(value)
            || self.matches_domain(value)
            || self.matches_repo(value)
            || self.matches_identity(value)
    }
}

/// A signed authorization manifest that bounds active security operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeManifest {
    /// Unique identifier of this scope manifest.
    pub id: String,
    /// Operator or authority that issued the manifest.
    pub issuer: String,
    /// Deployment tier governed by this manifest.
    pub tier: EnvironmentTier,
    /// Targets authorized for active operations.
    pub targets: ScopeTarget,
    /// Rate and concurrency limits for active jobs.
    pub rate_budget: RateBudget,
    /// Inclusive start of the valid time window.
    pub valid_from: DateTime<Utc>,
    /// Exclusive end of the valid time window.
    pub valid_until: DateTime<Utc>,
    /// Hex-encoded canonical signature (HMAC-SHA256 or SHA-256 digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl ScopeManifest {
    /// Builds the deterministic canonical byte representation of the manifest fields.
    ///
    /// Target lists are sorted before hashing so reordering entries does not change the
    /// digest. The `signature` field is excluded.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(CANONICAL_DOMAIN);
        push_str(&mut buffer, &self.id);
        push_str(&mut buffer, &self.issuer);
        push_str(&mut buffer, self.tier.as_str());
        buffer.extend_from_slice(&self.valid_from.timestamp().to_be_bytes());
        buffer.extend_from_slice(&self.valid_from.timestamp_subsec_nanos().to_be_bytes());
        buffer.extend_from_slice(&self.valid_until.timestamp().to_be_bytes());
        buffer.extend_from_slice(&self.valid_until.timestamp_subsec_nanos().to_be_bytes());
        buffer.extend_from_slice(&self.rate_budget.max_requests_per_minute.to_be_bytes());
        buffer.extend_from_slice(&self.rate_budget.max_concurrency.to_be_bytes());
        push_sorted_list(&mut buffer, &self.targets.cidrs);
        push_sorted_list(&mut buffer, &self.targets.domains);
        push_sorted_list(&mut buffer, &self.targets.repos);
        push_sorted_list(&mut buffer, &self.targets.identities);
        buffer
    }

    /// Computes the lowercase hex SHA-256 digest of the canonical manifest representation.
    #[must_use]
    pub fn canonical_digest(&self) -> String {
        let hash = Sha256::digest(self.canonical_bytes());
        hex::encode(hash)
    }

    /// Computes the lowercase hex HMAC-SHA256 signature of the canonical manifest bytes.
    #[must_use]
    pub fn compute_hmac(&self, secret: &[u8]) -> String {
        let mac = hmac_sha256(secret, &self.canonical_bytes());
        hex::encode(mac)
    }

    /// Signs the manifest with HMAC-SHA256 using `secret`, stores the signature, and returns it.
    pub fn sign(&mut self, secret: &[u8]) -> String {
        let sig = self.compute_hmac(secret);
        self.signature = Some(sig.clone());
        sig
    }

    /// Signs the manifest with its canonical SHA-256 digest, stores it in `signature`, and returns it.
    pub fn sign_digest(&mut self) -> String {
        let digest = self.canonical_digest();
        self.signature = Some(digest.clone());
        digest
    }

    /// Verifies the stored HMAC-SHA256 signature against `secret`.
    ///
    /// Returns [`Error::InvalidInput`] if `secret` is empty and [`Error::Integrity`] if the
    /// signature is missing, malformed, or does not match.
    pub fn verify_hmac(&self, secret: &[u8]) -> Result<()> {
        if secret.is_empty() {
            return Err(Error::InvalidInput(
                "signing secret must not be empty".to_owned(),
            ));
        }
        let Some(signature) = self.signature.as_deref() else {
            return Err(Error::Integrity(
                "scope manifest has no signature".to_owned(),
            ));
        };
        let actual = hex::decode(signature.trim()).map_err(|_| {
            Error::Integrity("scope manifest signature is not valid hex".to_owned())
        })?;
        let expected = hmac_sha256(secret, &self.canonical_bytes());
        if !constant_time_eq(&actual, &expected) {
            return Err(Error::Integrity(
                "scope manifest HMAC-SHA256 signature mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies the manifest canonical SHA-256 digest against `expected_digest`.
    ///
    /// If `self.signature` is set, it must also match `expected_digest`.
    pub fn verify_digest(&self, expected_digest: &str) -> Result<()> {
        let expected = hex::decode(expected_digest.trim())
            .map_err(|_| Error::InvalidInput("expected digest is not valid hex".to_owned()))?;
        let computed = Sha256::digest(self.canonical_bytes());
        if !constant_time_eq(&computed, &expected) {
            return Err(Error::Integrity(
                "scope manifest SHA-256 digest mismatch".to_owned(),
            ));
        }
        if let Some(signature) = self.signature.as_deref() {
            let stored = hex::decode(signature.trim()).map_err(|_| {
                Error::Integrity("scope manifest signature is not valid hex".to_owned())
            })?;
            if !constant_time_eq(&stored, &expected) {
                return Err(Error::Integrity(
                    "scope manifest signature does not match expected digest".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` if `instant` falls within `[valid_from, valid_until)`.
    #[must_use]
    pub fn is_active_at(&self, instant: DateTime<Utc>) -> bool {
        self.valid_from < self.valid_until
            && self.valid_from <= instant
            && instant < self.valid_until
    }

    /// Validates structural invariants and checks that the manifest is active at `instant`.
    pub fn validate_at(&self, instant: DateTime<Utc>) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(Error::InvalidInput(
                "scope manifest id must not be empty".to_owned(),
            ));
        }
        if self.issuer.trim().is_empty() {
            return Err(Error::InvalidInput(
                "scope manifest issuer must not be empty".to_owned(),
            ));
        }
        if self.valid_from >= self.valid_until {
            return Err(Error::InvalidInput(
                "scope manifest valid_from must be earlier than valid_until".to_owned(),
            ));
        }
        if self.targets.is_empty() {
            return Err(Error::InvalidInput(
                "scope manifest must define at least one authorized target".to_owned(),
            ));
        }
        if !self.rate_budget.is_valid() {
            return Err(Error::InvalidInput(
                "scope manifest rate_budget limits must be greater than zero".to_owned(),
            ));
        }
        if !self.is_active_at(instant) {
            return Err(Error::Denied(
                "scope manifest is outside its valid time window".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies the HMAC-SHA256 signature and validates the manifest at `instant`.
    pub fn verify_and_validate_hmac(&self, secret: &[u8], instant: DateTime<Utc>) -> Result<()> {
        self.verify_hmac(secret)?;
        self.validate_at(instant)
    }

    /// Converts this manifest into a `PolicyInput.environment` JSON object under
    /// `"scope_manifest"`.
    #[must_use]
    pub fn to_policy_environment(&self) -> Value {
        let mut targets = Map::new();
        targets.insert("cidrs".to_owned(), string_array(&self.targets.cidrs));
        targets.insert("domains".to_owned(), string_array(&self.targets.domains));
        targets.insert("repos".to_owned(), string_array(&self.targets.repos));
        targets.insert(
            "identities".to_owned(),
            string_array(&self.targets.identities),
        );

        let mut rate_budget = Map::new();
        rate_budget.insert(
            "max_requests_per_minute".to_owned(),
            Value::Number(Number::from(self.rate_budget.max_requests_per_minute)),
        );
        rate_budget.insert(
            "max_concurrency".to_owned(),
            Value::Number(Number::from(self.rate_budget.max_concurrency)),
        );

        let mut manifest = Map::new();
        manifest.insert("id".to_owned(), Value::String(self.id.clone()));
        manifest.insert("issuer".to_owned(), Value::String(self.issuer.clone()));
        manifest.insert(
            "tier".to_owned(),
            Value::String(self.tier.as_str().to_owned()),
        );
        manifest.insert("targets".to_owned(), Value::Object(targets));
        manifest.insert("rate_budget".to_owned(), Value::Object(rate_budget));
        manifest.insert(
            "valid_from".to_owned(),
            Value::String(self.valid_from.to_rfc3339()),
        );
        manifest.insert(
            "valid_until".to_owned(),
            Value::String(self.valid_until.to_rfc3339()),
        );
        manifest.insert("digest".to_owned(), Value::String(self.canonical_digest()));
        if let Some(signature) = &self.signature {
            manifest.insert("signature".to_owned(), Value::String(signature.clone()));
        }

        let mut environment = Map::new();
        environment.insert("scope_manifest".to_owned(), Value::Object(manifest));
        Value::Object(environment)
    }
}

fn string_array(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::String).collect())
}

fn push_str(buffer: &mut Vec<u8>, text: &str) {
    buffer.extend_from_slice(&(text.len() as u64).to_be_bytes());
    buffer.extend_from_slice(text.as_bytes());
}

fn push_sorted_list(buffer: &mut Vec<u8>, items: &[String]) {
    let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    buffer.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for item in sorted {
        push_str(buffer, item);
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut opad = [0x5cu8; HMAC_BLOCK_SIZE];
    for index in 0..HMAC_BLOCK_SIZE {
        ipad[index] ^= key_block[index];
        opad[index] ^= key_block[index];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut output = [0u8; 32];
    output.copy_from_slice(&outer_digest);
    output
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

enum ParsedCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl ParsedCidr {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(addr)) => (u32::from(addr) & mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(addr)) => (u128::from(addr) & mask) == *network,
            _ => false,
        }
    }
}

fn parse_cidr(text: &str) -> Option<ParsedCidr> {
    let (addr_part, prefix_part) = text.trim().split_once('/')?;
    let prefix: u32 = prefix_part.trim().parse().ok()?;
    match addr_part.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(addr) => parse_v4_cidr(addr, prefix),
        IpAddr::V6(addr) => parse_v6_cidr(addr, prefix),
    }
}

fn parse_v4_cidr(addr: Ipv4Addr, prefix: u32) -> Option<ParsedCidr> {
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some(ParsedCidr::V4 {
        network: u32::from(addr) & mask,
        mask,
    })
}

fn parse_v6_cidr(addr: Ipv6Addr, prefix: u32) -> Option<ParsedCidr> {
    if prefix > 128 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    Some(ParsedCidr::V6 {
        network: u128::from(addr) & mask,
        mask,
    })
}

fn normalize_domain(domain: &str) -> Option<String> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn domain_entry_matches(entry: &str, candidate: &str) -> bool {
    let Some(allowed) = normalize_domain(entry) else {
        return false;
    };
    if let Some(suffix) = allowed.strip_prefix('*') {
        if !suffix.starts_with('.') || suffix.len() <= 1 {
            return false;
        }
        candidate.ends_with(suffix) && candidate.len() > suffix.len()
    } else {
        candidate == allowed
    }
}

fn normalize_repo(repo: &str) -> Option<String> {
    let trimmed = repo.trim().trim_end_matches('/');
    let without_git = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    if without_git.is_empty() {
        return None;
    }
    Some(without_git.to_ascii_lowercase())
}

fn repo_entry_matches(entry: &str, candidate: &str) -> bool {
    let Some(allowed) = normalize_repo(entry) else {
        return false;
    };
    if let Some(prefix) = allowed.strip_suffix("/*") {
        if prefix.is_empty() {
            return false;
        }
        candidate
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|name| !name.is_empty())
    } else {
        candidate == allowed
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn sample_manifest() -> ScopeManifest {
        ScopeManifest {
            id: "scope-2026-staging-01".to_owned(),
            issuer: "secops@example.com".to_owned(),
            tier: EnvironmentTier::Staging,
            targets: ScopeTarget {
                cidrs: vec!["10.20.0.0/16".to_owned(), "2001:db8:abcd::/48".to_owned()],
                domains: vec![
                    "staging.example.com".to_owned(),
                    "*.app.staging.example.com".to_owned(),
                ],
                repos: vec!["acme/web-portal".to_owned(), "acme-labs/*".to_owned()],
                identities: vec![
                    "svc-scanner@example.com".to_owned(),
                    "sp-audit-01".to_owned(),
                ],
            },
            rate_budget: RateBudget::new(60, 4),
            valid_from: Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap(),
            valid_until: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            signature: None,
        }
    }

    #[test]
    fn valid_manifest_signs_verifies_and_validates() {
        let mut manifest = sample_manifest();
        let secret = b"operator-test-signing-key";
        let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();

        let signature = manifest.sign(secret);
        assert_eq!(signature.len(), 64);
        assert_eq!(manifest.signature.as_deref(), Some(signature.as_str()));

        manifest.verify_and_validate_hmac(secret, now).unwrap();

        let env = manifest.to_policy_environment();
        assert_eq!(env["scope_manifest"]["id"], "scope-2026-staging-01");
        assert_eq!(env["scope_manifest"]["tier"], "staging");
        assert_eq!(env["scope_manifest"]["signature"], signature);
        assert_eq!(env["scope_manifest"]["digest"], manifest.canonical_digest());
    }

    #[test]
    fn canonical_digest_is_deterministic_across_target_order() {
        let first = sample_manifest();
        let mut reordered = sample_manifest();
        reordered.targets.cidrs.reverse();
        reordered.targets.domains.reverse();
        reordered.targets.repos.reverse();
        reordered.targets.identities.reverse();

        assert_eq!(first.canonical_digest(), reordered.canonical_digest());
        assert_eq!(first.compute_hmac(b"key"), reordered.compute_hmac(b"key"));
    }

    #[test]
    fn digest_verification_succeeds_and_rejects_tampering() {
        let mut manifest = sample_manifest();
        let digest = manifest.sign_digest();
        manifest.verify_digest(&digest).unwrap();

        manifest.rate_budget.max_requests_per_minute = 600;
        let error = manifest.verify_digest(&digest).unwrap_err();
        assert!(matches!(error, Error::Integrity(_)));
    }

    #[test]
    fn tampered_manifest_fails_hmac_verification() {
        let mut manifest = sample_manifest();
        let secret = b"operator-test-signing-key";
        manifest.sign(secret);

        manifest.targets.cidrs.push("0.0.0.0/0".to_owned());
        let error = manifest.verify_hmac(secret).unwrap_err();
        assert!(matches!(error, Error::Integrity(_)));

        let wrong_secret = manifest.verify_hmac(b"different-secret").unwrap_err();
        assert!(matches!(wrong_secret, Error::Integrity(_)));
    }

    #[test]
    fn unsigned_manifest_or_empty_secret_fails_verification() {
        let manifest = sample_manifest();
        assert!(matches!(
            manifest.verify_hmac(b"secret"),
            Err(Error::Integrity(_))
        ));
        assert!(matches!(
            manifest.verify_hmac(b""),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn expired_and_not_yet_valid_manifests_are_rejected() {
        let mut manifest = sample_manifest();
        let secret = b"operator-test-signing-key";
        manifest.sign(secret);

        let before = Utc.with_ymd_and_hms(2026, 12, 30, 23, 59, 59).unwrap();
        assert!(!manifest.is_active_at(before));
        assert!(matches!(
            manifest.verify_and_validate_hmac(secret, before),
            Err(Error::Denied(_))
        ));

        let at_end = manifest.valid_until;
        assert!(!manifest.is_active_at(at_end));
        assert!(matches!(
            manifest.verify_and_validate_hmac(secret, at_end),
            Err(Error::Denied(_))
        ));

        let at_start = manifest.valid_from;
        assert!(manifest.is_active_at(at_start));
        manifest.verify_and_validate_hmac(secret, at_start).unwrap();
    }

    #[test]
    fn target_matching_covers_cidrs_domains_repos_and_identities() {
        let targets = sample_manifest().targets;

        // IPv4 & IPv6 CIDRs
        assert!(targets.matches_ip_str("10.20.42.7"));
        assert!(!targets.matches_ip_str("10.21.0.1"));
        assert!(targets.matches_ip_str("2001:db8:abcd:1::42"));
        assert!(!targets.matches_ip_str("2001:db8:ffff::1"));
        assert!(!targets.matches_ip_str("not-an-ip"));

        // Exact & wildcard domains
        assert!(targets.matches_domain("staging.example.com"));
        assert!(targets.matches_domain("STAGING.EXAMPLE.COM."));
        assert!(targets.matches_domain("api.app.staging.example.com"));
        assert!(!targets.matches_domain("app.staging.example.com"));
        assert!(!targets.matches_domain("evil-staging.example.com"));

        // Exact & org-wildcard repos
        assert!(targets.matches_repo("acme/web-portal"));
        assert!(targets.matches_repo("ACME/web-portal.git"));
        assert!(targets.matches_repo("acme-labs/fuzz-harness"));
        assert!(!targets.matches_repo("acme-labs/"));
        assert!(!targets.matches_repo("other/web-portal"));

        // Identities
        assert!(targets.matches_identity("svc-scanner@example.com"));
        assert!(targets.matches_identity("SP-AUDIT-01"));
        assert!(!targets.matches_identity("admin@example.com"));

        // EntityRef dispatch
        assert!(targets.matches_entity(&EntityRef::new(EntityKind::IpAddress, "10.20.1.5")));
        assert!(!targets.matches_entity(&EntityRef::new(EntityKind::IpAddress, "192.0.2.1")));
        assert!(targets.matches_entity(&EntityRef::new(
            EntityKind::Domain,
            "api.app.staging.example.com"
        )));
        assert!(targets.matches_entity(&EntityRef::new(EntityKind::Resource, "acme/web-portal")));
        assert!(
            targets.matches_entity(&EntityRef::new(EntityKind::ServicePrincipal, "sp-audit-01"))
        );
    }

    #[test]
    fn rate_budget_enforces_positive_bounds() {
        let budget = RateBudget::new(60, 4);
        assert!(budget.allows(60, 4));
        assert!(budget.allows(1, 1));
        assert!(!budget.allows(61, 4));
        assert!(!budget.allows(60, 5));
        assert!(!budget.allows(0, 1));
        assert!(!RateBudget::new(0, 4).is_valid());
    }
}
