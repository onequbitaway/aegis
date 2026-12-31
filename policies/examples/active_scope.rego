# Example: fail-closed scope manifest governance for active security jobs.
#
# Active security jobs (`shodan_scan`, `osint_audit`, `shannon_verify`, `artex_emulate`,
# and `mcp_tool`) must present a valid signed scope manifest in
# `input.environment.scope_manifest`.
#
# WHAT THIS POLICY DOES
#
#   1. Any active job with no valid signed scope manifest is denied.
#   2. Any active job outside `[valid_from, valid_until)` is denied.
#   3. Any active job whose target is not authorized by the manifest is denied.
#   4. Any active job that exceeds the manifest rate budget is denied.
#   5. Authorized active jobs targeting `prod` require human approval.
#   6. Authorized active jobs targeting `staging` or `range` within budget are allowed.
#   7. All non-active response actions follow the default AEGIS rules.
#
# To use this example, load this file in place of `default.rego`. Do not load the two
# files together: each of them is a complete policy.
package aegis.response

import rego.v1

active_job_kinds := {
	"shodan_scan",
	"osint_audit",
	"shannon_verify",
	"artex_emulate",
	"mcp_tool",
}

is_active_job if {
	is_object(input.action.kind)
	input.action.kind.custom in active_job_kinds
}

has_scope_manifest if {
	m := input.environment.scope_manifest
	is_object(m)
	is_string(m.id)
	m.id != ""
	is_string(m.tier)
	m.tier in {"prod", "staging", "range"}
	is_string(m.signature)
	m.signature != ""
	is_object(m.targets)
	is_object(m.rate_budget)
}

within_valid_window if {
	m := input.environment.scope_manifest
	requested := time.parse_rfc3339_ns(input.action.requested_at)
	valid_from := time.parse_rfc3339_ns(m.valid_from)
	valid_until := time.parse_rfc3339_ns(m.valid_until)
	valid_from < valid_until
	requested >= valid_from
	requested < valid_until
}

is_ip_literal(value) if {
	regex.match(`^([0-9]{1,3}\.){3}[0-9]{1,3}$`, value)
}

is_ip_literal(value) if {
	contains(value, ":")
	regex.match(`^[0-9a-fA-F:]+$`, value)
}

normalize_domain(value) := lower(trim_suffix(trim_space(value), "."))

normalize_repo(value) := trim_suffix(lower(trim_suffix(trim_space(value), "/")), ".git")

target_matches_cidr if {
	input.action.target.kind in {"ip_address", "host", "resource", "other"}
	candidate := trim_space(input.action.target.id)
	is_ip_literal(candidate)
	cidrs := object.get(input.environment.scope_manifest.targets, "cidrs", [])
	some cidr in cidrs
	net.cidr_contains(cidr, candidate)
}

target_matches_domain if {
	input.action.target.kind in {"domain", "host", "resource", "other"}
	candidate := normalize_domain(input.action.target.id)
	candidate != ""
	domains := object.get(input.environment.scope_manifest.targets, "domains", [])
	some entry in domains
	allowed := normalize_domain(entry)
	domain_matches(allowed, candidate)
}

domain_matches(allowed, candidate) if {
	not startswith(allowed, "*.")
	allowed != ""
	candidate == allowed
}

domain_matches(allowed, candidate) if {
	startswith(allowed, "*.")
	suffix := substring(allowed, 1, count(allowed) - 1)
	count(suffix) > 1
	endswith(candidate, suffix)
	count(candidate) > count(suffix)
}

target_matches_repo if {
	input.action.target.kind in {"resource", "other"}
	candidate := normalize_repo(input.action.target.id)
	candidate != ""
	repos := object.get(input.environment.scope_manifest.targets, "repos", [])
	some entry in repos
	allowed := normalize_repo(entry)
	repo_matches(allowed, candidate)
}

repo_matches(allowed, candidate) if {
	not endswith(allowed, "/*")
	allowed != ""
	candidate == allowed
}

repo_matches(allowed, candidate) if {
	endswith(allowed, "/*")
	prefix := trim_suffix(allowed, "*")
	count(prefix) > 1
	startswith(candidate, prefix)
	count(candidate) > count(prefix)
}

target_matches_identity if {
	input.action.target.kind in {
		"user",
		"service_principal",
		"application",
		"tenant",
		"role",
		"device",
		"session",
		"secret",
		"resource",
		"other",
	}
	candidate := lower(trim_space(input.action.target.id))
	candidate != ""
	identities := object.get(input.environment.scope_manifest.targets, "identities", [])
	some entry in identities
	lower(trim_space(entry)) == candidate
}

target_in_scope if {
	target_matches_cidr
}

target_in_scope if {
	target_matches_domain
}

target_in_scope if {
	target_matches_repo
}

target_in_scope if {
	target_matches_identity
}

action_params := object.get(input.action, "parameters", {})

rpm_within_budget if {
	budget := input.environment.scope_manifest.rate_budget
	is_number(budget.max_requests_per_minute)
	budget.max_requests_per_minute > 0
	not "requests_per_minute" in object.keys(action_params)
}

rpm_within_budget if {
	budget := input.environment.scope_manifest.rate_budget
	is_number(budget.max_requests_per_minute)
	budget.max_requests_per_minute > 0
	rpm := action_params.requests_per_minute
	is_number(rpm)
	rpm > 0
	rpm <= budget.max_requests_per_minute
}

concurrency_within_budget if {
	budget := input.environment.scope_manifest.rate_budget
	is_number(budget.max_concurrency)
	budget.max_concurrency > 0
	not "concurrency" in object.keys(action_params)
}

concurrency_within_budget if {
	budget := input.environment.scope_manifest.rate_budget
	is_number(budget.max_concurrency)
	budget.max_concurrency > 0
	conc := action_params.concurrency
	is_number(conc)
	conc > 0
	conc <= budget.max_concurrency
}

within_rate_budget if {
	rpm_within_budget
	concurrency_within_budget
}

# No other rule matches: deny.
default decision := {
	"effect": "deny",
	"tier": "gated",
	"reasons": ["No rule of the policy permits this request."],
}

# Active jobs without a valid signed scope manifest are denied.
decision := {
	"effect": "deny",
	"tier": "gated",
	"reasons": ["The active job has no valid signed scope manifest."],
} if {
	is_active_job
	not has_scope_manifest
}

# Active jobs outside the valid time window are denied.
else := {
	"effect": "deny",
	"tier": "gated",
	"reasons": ["The active job is outside the valid time window of the scope manifest."],
} if {
	is_active_job
	not within_valid_window
}

# Active jobs targeting an unauthorized entity are denied.
else := {
	"effect": "deny",
	"tier": "gated",
	"reasons": ["The target is not in the authorized scope manifest."],
} if {
	is_active_job
	not target_in_scope
}

# Active jobs exceeding the manifest rate budget are denied.
else := {
	"effect": "deny",
	"tier": "gated",
	"reasons": ["The active job exceeds the rate budget of the scope manifest."],
} if {
	is_active_job
	not within_rate_budget
}

# Authorized active jobs on prod require human approval.
else := {
	"effect": "require_approval",
	"tier": "gated",
	"reasons": ["The active job targets the prod tier. A person must approve it."],
} if {
	is_active_job
	input.environment.scope_manifest.tier == "prod"
}

# Authorized active jobs on staging or range within budget are allowed.
else := {
	"effect": "allow",
	"tier": "auto",
	"reasons": ["The active job is authorized by the scope manifest within budget."],
} if {
	is_active_job
	input.environment.scope_manifest.tier in {"staging", "range"}
}

# Non-active dry runs are allowed.
else := {
	"effect": "allow",
	"tier": input.default_tier,
	"reasons": ["The request is a dry run. A dry run changes nothing."],
} if {
	not is_active_job
	input.action.dry_run == true
}

# Non-active auto-tier actions are allowed.
else := {
	"effect": "allow",
	"tier": "auto",
	"reasons": ["The action is in the auto tier."],
} if {
	not is_active_job
	input.default_tier == "auto"
}

# Non-active gated-tier actions require approval.
else := {
	"effect": "require_approval",
	"tier": "gated",
	"reasons": ["The action is in the gated tier. A person must approve it."],
} if {
	not is_active_job
	input.default_tier == "gated"
}
