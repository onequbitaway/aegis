//! Surface graph relation conventions and SARIF 2.1.0 ingestion.
//!
//! This module defines normalized relation names for purple-team and attack-surface
//! graphs, parses SARIF 2.1.0 JSON logs from static or dynamic scanners, and writes
//! findings and asset links into a [`DefensiveGraph`].

use std::collections::BTreeMap;

use aegis_contracts::common::EntityRef;
use aegis_contracts::graph::{DefensiveGraph, GraphEdge, GraphNode, NodeId, NodeKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::ShareError;
use crate::secrets::scrub_secrets;
use crate::text::{MAX_TEXT_CHARS, MAX_TOKEN_CHARS, clean};

/// The SARIF specification version that this module accepts.
pub const SARIF_VERSION: &str = "2.1.0";

/// Normalized [`GraphEdge::relation`] values for attack-surface and purple-team graphs.
pub mod surface_relation {
    /// A finding or surface is exposed on an asset.
    pub const EXPOSED_ON: &str = "exposed_on";
    /// A finding is confirmed by a verification run or proof artifact.
    pub const VERIFIED_BY: &str = "verified_by";
    /// An assessment explored a path on an asset or surface.
    pub const EXPLORED_PATH: &str = "explored_path";
    /// A finding or explored path matched a defensive detection or alert.
    pub const DETECTED_BY: &str = "detected_by";
    /// A finding or explored path had no matching defensive detection.
    pub const DETECTION_GAP: &str = "detection_gap";
}

/// A parsed SARIF 2.1.0 log document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLog {
    /// The SARIF format version. Only [`SARIF_VERSION`] (`2.1.0`) is accepted.
    pub version: String,
    /// Optional JSON schema URI.
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// The analysis runs recorded in the log.
    #[serde(default)]
    pub runs: Vec<SarifRun>,
}

/// One analysis run in a [`SarifLog`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    /// The tool that produced this run.
    pub tool: SarifTool,
    /// The findings reported in this run.
    #[serde(default)]
    pub results: Vec<SarifResult>,
}

/// The tool section of a [`SarifRun`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifTool {
    /// The primary tool driver.
    pub driver: SarifDriver,
}

/// The primary scanner driver metadata in a [`SarifTool`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    /// The scanner name, for example `Shannon` or `Semgrep`.
    pub name: String,
    /// Optional scanner version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Rule definitions referenced by results in the run.
    #[serde(default)]
    pub rules: Vec<SarifRule>,
}

/// A rule definition in [`SarifDriver::rules`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRule {
    /// The stable rule identifier.
    pub id: String,
    /// Optional human-readable rule name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional short description of the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_description: Option<SarifMessage>,
    /// Optional full description of the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_description: Option<SarifMessage>,
    /// Optional default severity configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_configuration: Option<SarifRuleConfiguration>,
    /// Additional tool-specific rule properties, such as CWE tags or CVSS scores.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Value>,
}

/// Default configuration for a [`SarifRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRuleConfiguration {
    /// Default SARIF severity level (`error`, `warning`, `note`, or `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
}

/// One raw result entry in [`SarifRun::results`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    /// The rule identifier for this result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Optional index into [`SarifDriver::rules`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<usize>,
    /// Optional SARIF severity level (`error`, `warning`, `note`, or `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// The finding message.
    #[serde(default)]
    pub message: SarifMessage,
    /// Locations where the scanner observed the finding.
    #[serde(default)]
    pub locations: Vec<SarifLocation>,
    /// Stable fingerprints computed by the scanner.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fingerprints: BTreeMap<String, String>,
    /// Partial fingerprints computed by the scanner.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
    /// Additional tool-specific result properties, such as `cwe` or `cvss`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Value>,
}

/// A SARIF message object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifMessage {
    /// Plain-text message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Markdown message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
}

impl SarifMessage {
    fn best_text(&self) -> &str {
        self.text
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                self.markdown
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
            })
            .unwrap_or("")
    }
}

/// A SARIF location wrapper.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    /// Physical file or URI location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_location: Option<SarifPhysicalLocation>,
}

/// A SARIF physical location.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    /// Artifact URI descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_location: Option<SarifArtifactLocation>,
    /// Source region descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

/// A SARIF artifact location.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    /// Relative path or URI of the scanned artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// A SARIF source region.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    /// 1-based starting line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    /// Optional 1-based ending line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u64>,
    /// Optional 1-based starting column number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u64>,
}

/// A normalized finding extracted from a [`SarifLog`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifFinding {
    /// The SARIF rule identifier.
    pub rule_id: String,
    /// The name of the scanner tool driver.
    pub tool_name: String,
    /// Normalized SARIF severity level (`error`, `warning`, `note`, or `none`).
    pub level: String,
    /// Cleaned and secret-scrubbed finding message.
    pub message: String,
    /// Primary artifact URI, if the result provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_uri: Option<String>,
    /// 1-based start line in the artifact, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    /// Normalized CWE identifier (for example `CWE-89`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// CVSS score (0.0 to 10.0), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    /// Primary scanner fingerprint, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Summary returned by [`ingest_sarif_into_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifImportSummary {
    /// The graph node identifier of the target asset.
    pub target_asset: NodeId,
    /// The environment tier recorded on imported findings.
    pub environment_tier: String,
    /// Number of SARIF runs processed.
    pub runs_processed: usize,
    /// Number of findings upserted as [`NodeKind::Finding`] nodes.
    pub findings_imported: usize,
    /// Number of [`surface_relation::EXPOSED_ON`] edges upserted.
    pub edges_created: usize,
    /// Identifiers of the finding nodes upserted into the graph.
    pub finding_node_ids: Vec<NodeId>,
}

impl SarifLog {
    /// Parses and validates a SARIF 2.1.0 JSON document.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::Sarif`] if the JSON is malformed, the `version` field is
    /// not `2.1.0`, or any run has an empty tool driver name.
    pub fn from_json(sarif_json: &str) -> Result<Self, ShareError> {
        let log: Self = serde_json::from_str(sarif_json)
            .map_err(|error| ShareError::sarif(format!("failed to parse JSON: {error}")))?;
        if log.version != SARIF_VERSION {
            return Err(ShareError::sarif(format!(
                "unsupported SARIF version '{}'; expected '{SARIF_VERSION}'",
                log.version
            )));
        }
        for (index, run) in log.runs.iter().enumerate() {
            if run.tool.driver.name.trim().is_empty() {
                return Err(ShareError::sarif(format!(
                    "run {index} has an empty tool.driver.name"
                )));
            }
        }
        Ok(log)
    }

    /// Extracts normalized [`SarifFinding`] values from all runs in the log.
    #[must_use]
    pub fn findings(&self) -> Vec<SarifFinding> {
        let mut findings = Vec::new();
        for run in &self.runs {
            let tool_name = clean(&scrub_secrets(run.tool.driver.name.trim()), MAX_TOKEN_CHARS);
            let rules_by_id: BTreeMap<&str, &SarifRule> = run
                .tool
                .driver
                .rules
                .iter()
                .map(|rule| (rule.id.as_str(), rule))
                .collect();

            for result in &run.results {
                let rule = result
                    .rule_index
                    .and_then(|index| run.tool.driver.rules.get(index))
                    .or_else(|| {
                        result
                            .rule_id
                            .as_deref()
                            .and_then(|id| rules_by_id.get(id).copied())
                    });

                let rule_id = result
                    .rule_id
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .or_else(|| rule.map(|entry| entry.id.as_str()))
                    .unwrap_or("unknown");
                let rule_id = clean(&scrub_secrets(rule_id.trim()), MAX_TOKEN_CHARS);

                let level = normalize_level(result.level.as_deref().or_else(|| {
                    rule.and_then(|entry| {
                        entry
                            .default_configuration
                            .as_ref()
                            .and_then(|config| config.level.as_deref())
                    })
                }));

                let raw_message = result.message.best_text();
                let fallback_message = rule
                    .and_then(|entry| entry.short_description.as_ref())
                    .map(SarifMessage::best_text)
                    .unwrap_or("");
                let chosen_message = if raw_message.is_empty() {
                    fallback_message
                } else {
                    raw_message
                };
                let message = clean(&scrub_secrets(chosen_message), MAX_TEXT_CHARS);

                let physical = result
                    .locations
                    .first()
                    .and_then(|location| location.physical_location.as_ref());
                let artifact_uri = physical
                    .and_then(|location| location.artifact_location.as_ref())
                    .and_then(|artifact| artifact.uri.as_deref())
                    .map(str::trim)
                    .filter(|uri| !uri.is_empty())
                    .map(|uri| clean(&scrub_secrets(uri), MAX_TEXT_CHARS));
                let start_line = physical
                    .and_then(|location| location.region.as_ref())
                    .and_then(|region| region.start_line);

                let cwe = extract_cwe(&result.properties)
                    .or_else(|| rule.and_then(|entry| extract_cwe(&entry.properties)));
                let cvss = extract_cvss(&result.properties)
                    .or_else(|| rule.and_then(|entry| extract_cvss(&entry.properties)));

                let fingerprint = result
                    .fingerprints
                    .values()
                    .next()
                    .or_else(|| result.partial_fingerprints.values().next())
                    .map(|value| clean(&scrub_secrets(value.trim()), MAX_TOKEN_CHARS))
                    .filter(|value| !value.is_empty());

                findings.push(SarifFinding {
                    rule_id,
                    tool_name: tool_name.clone(),
                    level,
                    message,
                    artifact_uri,
                    start_line,
                    cwe,
                    cvss,
                    fingerprint,
                });
            }
        }
        findings
    }
}

impl SarifFinding {
    /// Computes a deterministic [`NodeId`] for this finding on `target_asset`.
    #[must_use]
    pub fn node_id(&self, target_asset: &EntityRef) -> NodeId {
        let asset_id = NodeId::for_entity(target_asset);
        let mut hasher = Sha256::new();
        hash_field(&mut hasher, &self.tool_name);
        hash_field(&mut hasher, &self.rule_id);
        hash_field(&mut hasher, &asset_id.0);
        hash_field(&mut hasher, self.artifact_uri.as_deref().unwrap_or(""));
        hash_field(
            &mut hasher,
            &self
                .start_line
                .map(|line| line.to_string())
                .unwrap_or_default(),
        );
        hash_field(
            &mut hasher,
            self.fingerprint.as_deref().unwrap_or(&self.message),
        );
        let digest = hex::encode(hasher.finalize());
        let short = digest.get(..32).unwrap_or(&digest);
        NodeId(format!("finding:sarif:{short}"))
    }

    /// Maps this finding into a [`GraphNode`] of kind [`NodeKind::Finding`].
    #[must_use]
    pub fn to_graph_node(
        &self,
        target_asset: &EntityRef,
        environment_tier: &str,
        updated_at: DateTime<Utc>,
    ) -> GraphNode {
        let tier = clean(&scrub_secrets(environment_tier.trim()), MAX_TOKEN_CHARS);
        let label = if self.message.is_empty() {
            format!("[{}] {}", self.tool_name, self.rule_id)
        } else {
            clean(
                &format!("[{}] {}: {}", self.tool_name, self.rule_id, self.message),
                MAX_TOKEN_CHARS,
            )
        };

        let mut properties = BTreeMap::new();
        properties.insert(
            "sarif_rule_id".to_owned(),
            Value::String(self.rule_id.clone()),
        );
        properties.insert(
            "tool_name".to_owned(),
            Value::String(self.tool_name.clone()),
        );
        properties.insert("level".to_owned(), Value::String(self.level.clone()));
        properties.insert("environment_tier".to_owned(), Value::String(tier));

        if !self.message.is_empty() {
            properties.insert("message".to_owned(), Value::String(self.message.clone()));
        }
        if let Some(uri) = &self.artifact_uri {
            properties.insert("artifact_uri".to_owned(), Value::String(uri.clone()));
        }
        if let Some(line) = self.start_line {
            properties.insert("start_line".to_owned(), Value::from(line));
        }
        if let Some(cwe) = &self.cwe {
            properties.insert("cwe".to_owned(), Value::String(cwe.clone()));
        }
        if let Some(cvss) = self.cvss.filter(|score| score.is_finite()) {
            properties.insert("cvss".to_owned(), Value::from(cvss));
        }

        GraphNode {
            id: self.node_id(target_asset),
            kind: NodeKind::Finding,
            label,
            properties,
            updated_at,
        }
    }

    /// Maps this finding into a [`GraphEdge`] linking it to `target_asset` via
    /// [`surface_relation::EXPOSED_ON`].
    #[must_use]
    pub fn to_asset_edge(&self, target_asset: &EntityRef, environment_tier: &str) -> GraphEdge {
        let tier = clean(&scrub_secrets(environment_tier.trim()), MAX_TOKEN_CHARS);
        let mut edge = GraphEdge::new(
            self.node_id(target_asset),
            surface_relation::EXPOSED_ON,
            NodeId::for_entity(target_asset),
        );
        edge.properties
            .insert("environment_tier".to_owned(), Value::String(tier));
        edge
    }
}

/// Parses a SARIF 2.1.0 JSON log and persists its findings into `graph`.
///
/// If the node for `target_asset` is not yet in `graph`, this function upserts it first
/// using [`GraphNode::from_entity`]. Each SARIF result is upserted as a
/// [`NodeKind::Finding`] node and linked to the target asset node with a
/// [`surface_relation::EXPOSED_ON`] edge.
///
/// # Errors
///
/// Returns [`ShareError::InvalidOption`] if `environment_tier` is empty,
/// [`ShareError::Sarif`] if `sarif_json` is not valid SARIF 2.1.0, or
/// [`ShareError::Graph`] if a graph write fails.
pub async fn ingest_sarif_into_graph(
    graph: &dyn DefensiveGraph,
    sarif_json: &str,
    target_asset: &EntityRef,
    environment_tier: &str,
) -> Result<SarifImportSummary, ShareError> {
    if environment_tier.trim().is_empty() {
        return Err(ShareError::option("environment_tier", "must not be empty"));
    }

    let log = SarifLog::from_json(sarif_json)?;
    let findings = log.findings();
    let asset_id = NodeId::for_entity(target_asset);
    let tier = clean(&scrub_secrets(environment_tier.trim()), MAX_TOKEN_CHARS);

    if graph.node(&asset_id).await?.is_none() {
        let mut asset_node = GraphNode::from_entity(target_asset);
        asset_node
            .properties
            .insert("environment_tier".to_owned(), Value::String(tier.clone()));
        graph.upsert_node(asset_node).await?;
    }

    let now = Utc::now();
    let mut finding_node_ids = Vec::with_capacity(findings.len());
    for finding in &findings {
        let node = finding.to_graph_node(target_asset, &tier, now);
        let edge = finding.to_asset_edge(target_asset, &tier);
        let id = node.id.clone();
        graph.upsert_node(node).await?;
        graph.upsert_edge(edge).await?;
        finding_node_ids.push(id);
    }

    Ok(SarifImportSummary {
        target_asset: asset_id,
        environment_tier: tier,
        runs_processed: log.runs.len(),
        findings_imported: finding_node_ids.len(),
        edges_created: finding_node_ids.len(),
        finding_node_ids,
    })
}

fn hash_field(hasher: &mut Sha256, value: &str) {
    let length = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(length.to_be_bytes());
    hasher.update(value.as_bytes());
}

fn normalize_level(raw: Option<&str>) -> String {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("error") => "error".to_owned(),
        Some("warning") => "warning".to_owned(),
        Some("note") => "note".to_owned(),
        Some("none") => "none".to_owned(),
        _ => "warning".to_owned(),
    }
}

fn extract_cwe(properties: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(value) = properties.get("cwe").or_else(|| properties.get("CWE"))
        && let Some(normalized) = cwe_from_value(value)
    {
        return Some(normalized);
    }
    if let Some(Value::Array(tags)) = properties.get("tags") {
        for tag in tags {
            if let Some(text) = tag.as_str()
                && let Some(normalized) = normalize_cwe_str(text)
            {
                return Some(normalized);
            }
        }
    }
    None
}

fn cwe_from_value(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => normalize_cwe_str(text),
        Value::Number(number) => number.as_u64().map(|id| format!("CWE-{id}")),
        Value::Array(items) => items.iter().find_map(cwe_from_value),
        _ => None,
    }
}

fn normalize_cwe_str(text: &str) -> Option<String> {
    let upper = text.trim().to_ascii_uppercase();
    if let Some(position) = upper.find("CWE-") {
        let rest = upper.get(position + 4..)?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            return Some(format!("CWE-{digits}"));
        }
    }
    None
}

fn extract_cvss(properties: &BTreeMap<String, Value>) -> Option<f64> {
    for key in ["cvss", "cvssScore", "cvss_score", "security-severity"] {
        if let Some(value) = properties.get(key)
            && let Some(score) = parse_cvss_value(value)
        {
            return Some(score);
        }
    }
    None
}

fn parse_cvss_value(value: &Value) -> Option<f64> {
    let score = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if score.is_finite() && (0.0..=10.0).contains(&score) {
        Some(score)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use aegis_contracts::common::EntityKind;
    use aegis_contracts::graph::Direction;
    use aegis_testkit::MemoryGraph;
    use serde_json::json;

    use super::*;

    fn sample_sarif() -> String {
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Shannon",
                            "version": "1.2.0",
                            "rules": [
                                {
                                    "id": "SHANNON-SQLI-001",
                                    "shortDescription": { "text": "SQL injection in query builder" },
                                    "defaultConfiguration": { "level": "error" },
                                    "properties": {
                                        "tags": ["security", "external/cwe/cwe-89"],
                                        "security-severity": "9.8"
                                    }
                                },
                                {
                                    "id": "SHANNON-XSS-002",
                                    "shortDescription": { "text": "Reflected cross-site scripting" },
                                    "defaultConfiguration": { "level": "warning" }
                                }
                            ]
                        }
                    },
                    "results": [
                        {
                            "ruleId": "SHANNON-SQLI-001",
                            "ruleIndex": 0,
                            "message": { "text": "Unsanitized input reaches login query" },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": "src/auth/login.rs" },
                                        "region": { "startLine": 42 }
                                    }
                                }
                            ],
                            "partialFingerprints": {
                                "primaryLocationLineHash": "abc123def456"
                            }
                        },
                        {
                            "ruleId": "SHANNON-XSS-002",
                            "level": "note",
                            "message": { "text": "Header echoed with token=ghp_1234567890ABCDEFGHIJ" },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": "src/http/echo.rs" },
                                        "region": { "startLine": 17 }
                                    }
                                }
                            ],
                            "properties": {
                                "cwe": "CWE-79",
                                "cvss": 6.1
                            }
                        }
                    ]
                }
            ]
        })
        .to_string()
    }

    #[test]
    fn surface_relation_constants_are_normalized() {
        assert_eq!(surface_relation::EXPOSED_ON, "exposed_on");
        assert_eq!(surface_relation::VERIFIED_BY, "verified_by");
        assert_eq!(surface_relation::EXPLORED_PATH, "explored_path");
        assert_eq!(surface_relation::DETECTED_BY, "detected_by");
        assert_eq!(surface_relation::DETECTION_GAP, "detection_gap");
    }

    #[test]
    fn parses_sarif_210_findings_with_rule_fallbacks_and_secret_scrubbing() {
        let log = SarifLog::from_json(&sample_sarif()).unwrap();
        assert_eq!(log.version, SARIF_VERSION);
        let findings = log.findings();
        assert_eq!(findings.len(), 2);

        let first = &findings[0];
        assert_eq!(first.rule_id, "SHANNON-SQLI-001");
        assert_eq!(first.tool_name, "Shannon");
        assert_eq!(first.level, "error");
        assert_eq!(first.artifact_uri.as_deref(), Some("src/auth/login.rs"));
        assert_eq!(first.start_line, Some(42));
        assert_eq!(first.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(first.cvss, Some(9.8));
        assert_eq!(first.fingerprint.as_deref(), Some("abc123def456"));

        let second = &findings[1];
        assert_eq!(second.rule_id, "SHANNON-XSS-002");
        assert_eq!(second.level, "note");
        assert_eq!(second.cwe.as_deref(), Some("CWE-79"));
        assert_eq!(second.cvss, Some(6.1));
        assert!(!second.message.contains("ghp_1234567890ABCDEFGHIJ"));
        assert!(second.message.contains("[secret removed]"));
    }

    #[test]
    fn rejects_unsupported_sarif_version_and_empty_driver_name() {
        let wrong_version = json!({ "version": "1.0.0", "runs": [] }).to_string();
        let error = SarifLog::from_json(&wrong_version).unwrap_err();
        assert!(matches!(error, ShareError::Sarif { .. }), "{error}");

        let empty_driver = json!({
            "version": "2.1.0",
            "runs": [{ "tool": { "driver": { "name": "   " } }, "results": [] }]
        })
        .to_string();
        let error = SarifLog::from_json(&empty_driver).unwrap_err();
        assert!(matches!(error, ShareError::Sarif { .. }), "{error}");
    }

    #[tokio::test]
    async fn ingests_sarif_findings_into_memory_graph_with_exposed_on_edges() {
        let graph = MemoryGraph::default();
        let target = EntityRef::new(EntityKind::Host, "api-staging-01").with_name("API Staging");

        let summary = ingest_sarif_into_graph(&graph, &sample_sarif(), &target, "staging")
            .await
            .unwrap();

        assert_eq!(summary.target_asset, NodeId::for_entity(&target));
        assert_eq!(summary.environment_tier, "staging");
        assert_eq!(summary.runs_processed, 1);
        assert_eq!(summary.findings_imported, 2);
        assert_eq!(summary.edges_created, 2);
        assert_eq!(summary.finding_node_ids.len(), 2);

        // Target asset plus 2 findings = 3 nodes.
        assert_eq!(graph.node_count(), 3);
        let asset_node = graph.node(&summary.target_asset).await.unwrap().unwrap();
        assert_eq!(asset_node.kind, NodeKind::Asset);
        assert_eq!(
            asset_node.properties.get("environment_tier"),
            Some(&json!("staging"))
        );

        let finding_nodes = graph.nodes_by_kind(NodeKind::Finding, 10).await.unwrap();
        assert_eq!(finding_nodes.len(), 2);

        let sqli = graph
            .node(&summary.finding_node_ids[0])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sqli.kind, NodeKind::Finding);
        assert_eq!(
            sqli.properties.get("sarif_rule_id"),
            Some(&json!("SHANNON-SQLI-001"))
        );
        assert_eq!(sqli.properties.get("tool_name"), Some(&json!("Shannon")));
        assert_eq!(sqli.properties.get("level"), Some(&json!("error")));
        assert_eq!(
            sqli.properties.get("artifact_uri"),
            Some(&json!("src/auth/login.rs"))
        );
        assert_eq!(sqli.properties.get("start_line"), Some(&json!(42)));
        assert_eq!(sqli.properties.get("cwe"), Some(&json!("CWE-89")));
        assert_eq!(sqli.properties.get("cvss"), Some(&json!(9.8)));
        assert_eq!(
            sqli.properties.get("environment_tier"),
            Some(&json!("staging"))
        );

        let incoming = graph
            .neighbors(
                &summary.target_asset,
                Some(surface_relation::EXPOSED_ON),
                Direction::Incoming,
            )
            .await
            .unwrap();
        assert_eq!(incoming.len(), 2);

        let edges = graph.edges();
        assert_eq!(edges.len(), 2);
        assert!(
            edges
                .iter()
                .all(|edge| edge.relation == surface_relation::EXPOSED_ON
                    && edge.to == summary.target_asset)
        );

        // Re-ingesting the same SARIF document is idempotent.
        let second = ingest_sarif_into_graph(&graph, &sample_sarif(), &target, "staging")
            .await
            .unwrap();
        assert_eq!(second.finding_node_ids, summary.finding_node_ids);
        assert_eq!(graph.node_count(), 3);
        assert_eq!(graph.edges().len(), 2);
    }

    #[tokio::test]
    async fn ingest_rejects_empty_environment_tier() {
        let graph = MemoryGraph::default();
        let target = EntityRef::new(EntityKind::Host, "api-staging-01");
        let error = ingest_sarif_into_graph(&graph, &sample_sarif(), &target, "  ")
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                ShareError::InvalidOption {
                    name: "environment_tier",
                    ..
                }
            ),
            "{error}"
        );
    }
}
