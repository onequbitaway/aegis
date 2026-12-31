//! CLI handlers for scope manifest verification, SARIF import, and purple-team graph diffs.

use std::path::Path;
use std::sync::Arc;

use aegis_contracts::common::{EntityKind, EntityRef};
use aegis_contracts::graph::{DefensiveGraph, GraphEdge, GraphNode, NodeId};
use aegis_memory::MemoryGraph;
use aegis_policy::ScopeManifest;
use aegis_share::sarif::ingest_sarif_into_graph;
use aegis_worker::PurpleDiffAnalyzer;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::Format;

/// Summary emitted by `aegis scope verify`.
#[derive(Debug, Serialize)]
struct ScopeVerifyReport {
    id: String,
    issuer: String,
    tier: String,
    canonical_digest: String,
    verification: String,
    valid_now: bool,
    cidr_count: usize,
    domain_count: usize,
    repo_count: usize,
    identity_count: usize,
}

/// Verifies a signed [`ScopeManifest`] JSON file against a digest or HMAC secret env var.
pub fn scope_verify(
    manifest_path: &Path,
    digest: Option<&str>,
    secret_env: Option<&str>,
    format: Format,
) -> Result<()> {
    let raw = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("cannot read scope manifest {}", manifest_path.display()))?;
    let manifest: ScopeManifest = serde_json::from_str(&raw)
        .with_context(|| format!("cannot parse scope manifest {}", manifest_path.display()))?;

    let verification = match (digest, secret_env) {
        (Some(expected), None) => {
            manifest
                .verify_digest(expected)
                .context("scope manifest digest verification failed")?;
            "sha256_digest".to_owned()
        }
        (None, Some(var_name)) => {
            let secret = std::env::var(var_name)
                .with_context(|| format!("environment variable {var_name} is not set"))?;
            manifest
                .verify_hmac(secret.as_bytes())
                .context("scope manifest HMAC-SHA256 verification failed")?;
            "hmac_sha256".to_owned()
        }
        (Some(_), Some(_)) => {
            bail!("pass either --digest or --secret-env, not both");
        }
        (None, None) => {
            bail!("pass --digest <hex> or --secret-env <ENV_VAR> to verify the manifest");
        }
    };

    manifest
        .validate_at(Utc::now())
        .context("scope manifest validation failed")?;

    let report = ScopeVerifyReport {
        id: manifest.id.clone(),
        issuer: manifest.issuer.clone(),
        tier: manifest.tier.as_str().to_owned(),
        canonical_digest: manifest.canonical_digest(),
        verification,
        valid_now: true,
        cidr_count: manifest.targets.cidrs.len(),
        domain_count: manifest.targets.domains.len(),
        repo_count: manifest.targets.repos.len(),
        identity_count: manifest.targets.identities.len(),
    };

    match format {
        Format::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Format::Text => {
            println!("Scope manifest valid");
            println!("  id:      {}", report.id);
            println!("  issuer:  {}", report.issuer);
            println!("  tier:    {}", report.tier);
            println!("  check:   {}", report.verification);
            println!("  digest:  {}", report.canonical_digest);
            println!(
                "  targets: {} cidrs, {} domains, {} repos, {} identities",
                report.cidr_count, report.domain_count, report.repo_count, report.identity_count
            );
        }
    }
    Ok(())
}

/// Imports a SARIF 2.1.0 JSON file into an in-memory [`DefensiveGraph`] and prints the summary.
pub async fn sarif_import(
    file: &Path,
    asset_id: &str,
    asset_kind: EntityKind,
    tier: &str,
    format: Format,
) -> Result<()> {
    let raw = std::fs::read_to_string(file)
        .with_context(|| format!("cannot read SARIF file {}", file.display()))?;
    let graph = MemoryGraph::default();
    let target = EntityRef::new(asset_kind, asset_id);
    let summary = ingest_sarif_into_graph(&graph, &raw, &target, tier)
        .await
        .context("SARIF ingestion failed")?;

    match format {
        Format::Json => {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Format::Text => {
            println!("SARIF import complete");
            println!("  target:   {}", summary.target_asset);
            println!("  tier:     {}", summary.environment_tier);
            println!("  runs:     {}", summary.runs_processed);
            println!("  findings: {}", summary.findings_imported);
            println!("  edges:    {}", summary.edges_created);
        }
    }
    Ok(())
}

/// A serialized graph snapshot for offline purple-team diffing.
#[derive(Debug, Deserialize)]
struct GraphSnapshot {
    #[serde(default)]
    nodes: Vec<GraphNode>,
    #[serde(default)]
    edges: Vec<GraphEdge>,
}

/// Runs [`PurpleDiffAnalyzer`] on a serialized graph snapshot and prints the gap report.
pub async fn purple_diff(graph_file: &Path, run_id: &str, format: Format) -> Result<()> {
    let raw = std::fs::read_to_string(graph_file)
        .with_context(|| format!("cannot read graph snapshot {}", graph_file.display()))?;
    let snapshot: GraphSnapshot = serde_json::from_str(&raw)
        .with_context(|| format!("cannot parse graph snapshot {}", graph_file.display()))?;

    let graph = Arc::new(MemoryGraph::default());
    for node in snapshot.nodes {
        graph
            .upsert_node(node)
            .await
            .context("cannot load graph node")?;
    }
    for edge in snapshot.edges {
        graph
            .upsert_edge(edge)
            .await
            .context("cannot load graph edge")?;
    }

    let analyzer = PurpleDiffAnalyzer::new(graph);
    let report = analyzer
        .analyze_run(&NodeId(run_id.to_owned()))
        .await
        .context("purple-team graph diff failed")?;

    match format {
        Format::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Format::Text => {
            println!("Purple-team detection gap report");
            println!("  run:      {}", report.run_id);
            println!("  steps:    {}", report.total_steps);
            println!("  detected: {}", report.detected_steps);
            println!("  decoys:   {}", report.decoy_intercepted_steps);
            println!("  missed:   {}", report.missed_steps);
            println!("  coverage: {:.1}%", report.coverage_percent);
            if !report.missed_techniques.is_empty() {
                let ids: Vec<&str> = report
                    .missed_techniques
                    .iter()
                    .map(|t| t.technique_id.as_str())
                    .collect();
                println!("  gaps:     {}", ids.join(", "));
            }
        }
    }
    Ok(())
}
