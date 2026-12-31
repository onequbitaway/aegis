//! Tests for `policies/examples/active_scope.rego` and `ScopeManifest` integration.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aegis_contracts::action::{ActionKind, ActionRequest};
use aegis_contracts::common::{EntityKind, EntityRef};
use aegis_contracts::policy::{ActionTier, PolicyEffect, PolicyInput, Principal, PrincipalKind};
use aegis_policy::{
    EnvironmentTier, PolicySources, RateBudget, RegoPolicyEngine, ScopeManifest, ScopeTarget,
};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;

const TEST_SECRET: &[u8] = b"unit-test-scope-manifest-secret";

fn load_active_scope_policy() -> RegoPolicyEngine {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../policies/examples/active_scope.rego");
    RegoPolicyEngine::load(PolicySources::new().policy_file(path)).unwrap()
}

fn signed_manifest(tier: EnvironmentTier) -> ScopeManifest {
    let mut manifest = ScopeManifest {
        id: "scope-test-01".to_owned(),
        issuer: "secops@example.com".to_owned(),
        tier,
        targets: ScopeTarget {
            cidrs: vec!["10.40.0.0/16".to_owned(), "2001:db8:40::/48".to_owned()],
            domains: vec![
                "staging.example.com".to_owned(),
                "*.range.example.com".to_owned(),
            ],
            repos: vec!["acme/api".to_owned(), "acme-sec/*".to_owned()],
            identities: vec!["sp-audit-01".to_owned()],
        },
        rate_budget: RateBudget::new(30, 2),
        valid_from: Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap(),
        valid_until: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
        signature: None,
    };
    manifest.sign(TEST_SECRET);
    manifest
}

fn active_input(
    job: &str,
    target: EntityRef,
    requested_at: DateTime<Utc>,
    manifest: Option<&ScopeManifest>,
) -> PolicyInput {
    let mut request = ActionRequest::new(
        ActionKind::Custom(job.to_owned()),
        target,
        "hunter",
        "Authorized active check.",
    );
    request.requested_at = requested_at;
    let principal = Principal::new("hunter", PrincipalKind::Agent, &["agent"]);
    let mut input = PolicyInput::new(request, principal);
    if let Some(m) = manifest {
        input.environment = m.to_policy_environment();
    }
    input
}

#[test]
fn staging_and_range_active_jobs_in_scope_and_budget_are_allowed() {
    let engine = load_active_scope_policy();
    let in_window = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();

    let cases = [
        (
            EnvironmentTier::Staging,
            "shodan_scan",
            EntityRef::new(EntityKind::IpAddress, "10.40.1.9"),
        ),
        (
            EnvironmentTier::Staging,
            "osint_audit",
            EntityRef::new(EntityKind::Domain, "staging.example.com"),
        ),
        (
            EnvironmentTier::Range,
            "shannon_verify",
            EntityRef::new(EntityKind::Host, "api.range.example.com"),
        ),
        (
            EnvironmentTier::Range,
            "artex_emulate",
            EntityRef::new(EntityKind::ServicePrincipal, "sp-audit-01"),
        ),
        (
            EnvironmentTier::Staging,
            "mcp_tool",
            EntityRef::new(EntityKind::Resource, "acme-sec/scanner"),
        ),
    ];

    for (tier, job, target) in cases {
        let manifest = signed_manifest(tier);
        let mut input = active_input(job, target, in_window, Some(&manifest));
        input
            .action
            .parameters
            .insert("requests_per_minute".to_owned(), json!(20));
        input
            .action
            .parameters
            .insert("concurrency".to_owned(), json!(2));

        let decision = engine.decide(&input);
        assert_eq!(
            decision.effect,
            PolicyEffect::Allow,
            "job={job}, tier={tier:?}: {decision:?}"
        );
        assert_eq!(decision.tier, ActionTier::Auto);
    }
}

#[test]
fn prod_active_jobs_in_scope_require_human_approval() {
    let engine = load_active_scope_policy();
    let in_window = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let manifest = signed_manifest(EnvironmentTier::Prod);

    let input = active_input(
        "shodan_scan",
        EntityRef::new(EntityKind::IpAddress, "10.40.2.15"),
        in_window,
        Some(&manifest),
    );
    let decision = engine.decide(&input);
    assert_eq!(
        decision.effect,
        PolicyEffect::RequireApproval,
        "{decision:?}"
    );
    assert_eq!(decision.tier, ActionTier::Gated);
}

#[test]
fn active_jobs_with_missing_or_unsigned_manifest_are_denied() {
    let engine = load_active_scope_policy();
    let in_window = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();

    let no_manifest = active_input(
        "osint_audit",
        EntityRef::new(EntityKind::Domain, "staging.example.com"),
        in_window,
        None,
    );
    assert_eq!(engine.decide(&no_manifest).effect, PolicyEffect::Deny);

    let mut unsigned = signed_manifest(EnvironmentTier::Range);
    unsigned.signature = None;
    let unsigned_input = active_input(
        "osint_audit",
        EntityRef::new(EntityKind::Domain, "staging.example.com"),
        in_window,
        Some(&unsigned),
    );
    assert_eq!(engine.decide(&unsigned_input).effect, PolicyEffect::Deny);
}

#[test]
fn active_jobs_out_of_scope_or_outside_window_or_over_budget_are_denied() {
    let engine = load_active_scope_policy();
    let in_window = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let expired = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    let manifest = signed_manifest(EnvironmentTier::Range);

    // Out-of-scope IP
    let bad_ip = active_input(
        "shodan_scan",
        EntityRef::new(EntityKind::IpAddress, "198.51.100.10"),
        in_window,
        Some(&manifest),
    );
    assert_eq!(engine.decide(&bad_ip).effect, PolicyEffect::Deny);

    // Out-of-scope domain
    let bad_domain = active_input(
        "osint_audit",
        EntityRef::new(EntityKind::Domain, "prod.other.example.com"),
        in_window,
        Some(&manifest),
    );
    assert_eq!(engine.decide(&bad_domain).effect, PolicyEffect::Deny);

    // Outside valid time window
    let outside_window = active_input(
        "shannon_verify",
        EntityRef::new(EntityKind::Domain, "api.range.example.com"),
        expired,
        Some(&manifest),
    );
    assert_eq!(engine.decide(&outside_window).effect, PolicyEffect::Deny);

    // Exceeds requests_per_minute budget
    let mut over_rpm = active_input(
        "artex_emulate",
        EntityRef::new(EntityKind::ServicePrincipal, "sp-audit-01"),
        in_window,
        Some(&manifest),
    );
    over_rpm
        .action
        .parameters
        .insert("requests_per_minute".to_owned(), json!(31));
    assert_eq!(engine.decide(&over_rpm).effect, PolicyEffect::Deny);

    // Exceeds concurrency budget
    let mut over_concurrency = active_input(
        "mcp_tool",
        EntityRef::new(EntityKind::Resource, "acme/api"),
        in_window,
        Some(&manifest),
    );
    over_concurrency
        .action
        .parameters
        .insert("concurrency".to_owned(), json!(3));
    assert_eq!(engine.decide(&over_concurrency).effect, PolicyEffect::Deny);
}
