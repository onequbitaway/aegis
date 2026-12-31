//! Purple-team graph diff analyzer.
//!
//! [`PurpleDiffAnalyzer`] queries [`aegis_contracts::DefensiveGraph`] for an authorized
//! emulation run, traverses its `explored_path` nodes, and compares them against
//! `detected_by` alerts and decoy hits on the same assets and ATT&CK techniques.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use aegis_contracts::detection::AttackTechnique;
use aegis_contracts::graph::{
    DefensiveGraph, Direction, GraphNode, NodeId, NodeKind, relation as graph_relation,
};
use aegis_contracts::{Error, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Graph relation names used by purple-team emulation and diff analysis.
pub mod relation {
    /// Connects an emulation run or step to the next explored step or asset.
    pub const EXPLORED_PATH: &str = "explored_path";
    /// Connects an explored step or asset to an alert node that detected it.
    pub const DETECTED_BY: &str = "detected_by";
    /// Connects an explored step or asset to a decoy node or decoy-hit alert.
    pub const DECOY_HIT: &str = "decoy_hit";
}

/// Graph node property keys read by [`PurpleDiffAnalyzer`].
pub mod property {
    /// A MITRE ATT&CK technique identifier, for example `T1098.001`.
    pub const TECHNIQUE_ID: &str = "technique_id";
    /// A MITRE ATT&CK tactic name, for example `privilege-escalation`.
    pub const TACTIC: &str = "tactic";
    /// A human-readable MITRE ATT&CK technique name.
    pub const TECHNIQUE_NAME: &str = "technique_name";
    /// A structured [`aegis_contracts::AttackTechnique`] or list of techniques on a node.
    pub const ATTACK: &str = "attack";
    /// An optional target asset [`aegis_contracts::NodeId`] string stored on a step node.
    pub const ASSET_ID: &str = "asset_id";
    /// Boolean flag indicating that a node is a decoy asset or canary.
    pub const IS_DECOY: &str = "is_decoy";
    /// Boolean flag indicating that a step or alert represents a decoy hit.
    pub const DECOY_HIT: &str = "decoy_hit";
    /// Origin subsystem of an alert node, for example `decoy`.
    pub const SOURCE: &str = "source";
}

/// Returns the canonical [`NodeId`] for an emulation run identifier.
#[must_use]
pub fn run_node_id(run_id: &str) -> NodeId {
    NodeId(format!("run:{run_id}"))
}

/// Defensive coverage status of one emulated step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// The step triggered at least one detection alert.
    Detected,
    /// The step hit a decoy asset, honeytoken, or decoy alert.
    DecoyIntercepted,
    /// Neither a detection alert nor a decoy intercepted the step.
    Missed,
}

/// One emulated step discovered along `explored_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatedStep {
    /// The graph node identifier of the step.
    pub node_id: NodeId,
    /// The display label of the step node.
    pub label: String,
    /// The ATT&CK technique associated with the step, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technique: Option<AttackTechnique>,
    /// The assets associated with this step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<NodeId>,
    /// `true` if at least one alert detected this step.
    pub detected: bool,
    /// `true` if a decoy asset or decoy alert intercepted this step.
    pub decoy_intercepted: bool,
    /// The overall coverage status of the step.
    pub status: StepStatus,
    /// Identifiers of alert nodes that matched this step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_ids: Vec<NodeId>,
    /// Identifiers of decoy nodes or decoy alerts that matched this step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoy_ids: Vec<NodeId>,
}

/// The kind of defensive control recommended to close a detection gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationKind {
    /// A candidate deterministic Sigma detection rule.
    SigmaRule,
    /// A candidate velocity or threshold detector.
    VelocityDetector,
}

/// Priority of a [`GapRecommendation`]. `Critical` is the highest priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationPriority {
    /// Low priority gap.
    Low,
    /// Medium priority gap.
    Medium,
    /// High priority gap.
    High,
    /// Critical priority gap requiring immediate coverage.
    Critical,
}

/// A prioritized defensive recommendation for a missed ATT&CK technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapRecommendation {
    /// Priority of this recommendation.
    pub priority: RecommendationPriority,
    /// Recommended defensive control type.
    pub kind: RecommendationKind,
    /// The missed ATT&CK technique addressed by this recommendation.
    pub technique: AttackTechnique,
    /// Number of missed emulated steps that used this technique.
    pub missed_step_count: usize,
    /// Emulated step node identifiers that were missed.
    pub affected_nodes: Vec<NodeId>,
    /// Short summary of the recommended detection.
    pub title: String,
    /// Explanation of why this gap matters and why this detector type fits.
    pub rationale: String,
    /// Candidate Sigma rule YAML or velocity-detector specification.
    pub candidate_artifact: String,
}

/// The structured result of a purple-team graph diff analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionGapReport {
    /// The graph node identifier of the analyzed emulation run.
    pub run_id: NodeId,
    /// Total number of emulated steps along `explored_path`.
    pub total_steps: usize,
    /// Number of emulated steps matched by at least one detection alert.
    pub detected_steps: usize,
    /// Number of emulated steps intercepted by a decoy.
    pub decoy_intercepted_steps: usize,
    /// Number of emulated steps with neither alert detection nor decoy interception.
    pub missed_steps: usize,
    /// Percentage of emulated steps covered by alerts or decoys (`0.0` to `100.0`).
    pub coverage_percent: f64,
    /// Deduplicated ATT&CK techniques from missed steps, sorted by technique identifier.
    pub missed_techniques: Vec<AttackTechnique>,
    /// Per-step diff breakdown in traversal order.
    pub steps: Vec<EmulatedStep>,
    /// Prioritized detection-gap recommendations.
    pub recommendations: Vec<GapRecommendation>,
    /// The time when the analyzer generated this report.
    pub generated_at: DateTime<Utc>,
}

/// Analyzes purple-team detection coverage by diffing `explored_path` against alerts and decoys.
pub struct PurpleDiffAnalyzer {
    graph: Arc<dyn DefensiveGraph>,
}

impl PurpleDiffAnalyzer {
    /// Makes a new analyzer backed by `graph`.
    #[must_use]
    pub fn new(graph: Arc<dyn DefensiveGraph>) -> Self {
        Self { graph }
    }

    /// Queries the graph for `run_node_id` and produces a [`DetectionGapReport`].
    ///
    /// Returns [`Error::NotFound`] if `run_node_id` does not exist in the graph.
    pub async fn analyze_run(&self, run_node_id: &NodeId) -> Result<DetectionGapReport> {
        let Some(_run_node) = self.graph.node(run_node_id).await? else {
            return Err(Error::NotFound(format!(
                "emulation run node {run_node_id} does not exist"
            )));
        };

        let explored_nodes = self.collect_explored_steps(run_node_id).await?;
        let mut steps = Vec::with_capacity(explored_nodes.len());

        for node in explored_nodes {
            let step = self.evaluate_step(&node).await?;
            steps.push(step);
        }

        let total_steps = steps.len();
        let detected_steps = steps.iter().filter(|step| step.detected).count();
        let decoy_intercepted_steps = steps.iter().filter(|step| step.decoy_intercepted).count();
        let missed_steps = steps
            .iter()
            .filter(|step| step.status == StepStatus::Missed)
            .count();
        let covered_steps = total_steps.saturating_sub(missed_steps);
        let coverage_percent = if total_steps == 0 {
            0.0
        } else {
            (covered_steps as f64 / total_steps as f64) * 100.0
        };

        let (missed_techniques, recommendations) = build_gaps_and_recommendations(&steps);

        Ok(DetectionGapReport {
            run_id: run_node_id.clone(),
            total_steps,
            detected_steps,
            decoy_intercepted_steps,
            missed_steps,
            coverage_percent,
            missed_techniques,
            steps,
            recommendations,
            generated_at: Utc::now(),
        })
    }

    /// Follows outgoing `explored_path` relations from `run_node_id` without revisiting nodes.
    async fn collect_explored_steps(&self, run_node_id: &NodeId) -> Result<Vec<GraphNode>> {
        let mut visited = BTreeSet::new();
        visited.insert(run_node_id.clone());

        let mut queue = VecDeque::new();
        queue.push_back(run_node_id.clone());

        let mut steps = Vec::new();
        while let Some(current) = queue.pop_front() {
            let neighbors = self
                .graph
                .neighbors(&current, Some(relation::EXPLORED_PATH), Direction::Outgoing)
                .await?;
            for neighbor in neighbors {
                if visited.insert(neighbor.id.clone()) {
                    queue.push_back(neighbor.id.clone());
                    steps.push(neighbor);
                }
            }
        }
        Ok(steps)
    }

    async fn evaluate_step(&self, step_node: &GraphNode) -> Result<EmulatedStep> {
        let technique = extract_step_technique(step_node);
        let step_technique_id = technique.as_ref().map(|item| item.technique_id.as_str());

        let mut alert_ids = BTreeSet::new();
        let mut decoy_ids = BTreeSet::new();

        if node_is_decoy(step_node) {
            decoy_ids.insert(step_node.id.clone());
        }

        // Direct `detected_by` neighbors on the step node.
        let direct_alerts = self
            .graph
            .neighbors(&step_node.id, Some(relation::DETECTED_BY), Direction::Both)
            .await?;
        for candidate in direct_alerts {
            if candidate.kind == NodeKind::Alert {
                alert_ids.insert(candidate.id.clone());
                if node_is_decoy(&candidate) {
                    decoy_ids.insert(candidate.id);
                }
            }
        }

        // Direct `decoy_hit` neighbors on the step node.
        let direct_decoys = self
            .graph
            .neighbors(&step_node.id, Some(relation::DECOY_HIT), Direction::Both)
            .await?;
        for candidate in direct_decoys {
            decoy_ids.insert(candidate.id.clone());
            if candidate.kind == NodeKind::Alert {
                alert_ids.insert(candidate.id);
            }
        }

        // Associated assets for cross-checking asset-level alerts and decoys.
        let assets = self.collect_step_assets(step_node).await?;
        for asset in &assets {
            if node_is_decoy(asset) {
                decoy_ids.insert(asset.id.clone());
            }

            let asset_detected_by = self
                .graph
                .neighbors(&asset.id, Some(relation::DETECTED_BY), Direction::Both)
                .await?;
            for candidate in asset_detected_by {
                if candidate.kind == NodeKind::Alert
                    && alert_matches_technique(&candidate, step_technique_id)
                {
                    alert_ids.insert(candidate.id.clone());
                    if node_is_decoy(&candidate) {
                        decoy_ids.insert(candidate.id);
                    }
                }
            }

            let asset_involves = self
                .graph
                .neighbors(
                    &asset.id,
                    Some(graph_relation::INVOLVES),
                    Direction::Incoming,
                )
                .await?;
            for candidate in asset_involves {
                if candidate.kind == NodeKind::Alert
                    && alert_matches_technique(&candidate, step_technique_id)
                {
                    alert_ids.insert(candidate.id.clone());
                    if node_is_decoy(&candidate) {
                        decoy_ids.insert(candidate.id);
                    }
                }
            }

            let asset_decoys = self
                .graph
                .neighbors(&asset.id, Some(relation::DECOY_HIT), Direction::Both)
                .await?;
            for candidate in asset_decoys {
                decoy_ids.insert(candidate.id.clone());
                if candidate.kind == NodeKind::Alert {
                    alert_ids.insert(candidate.id);
                }
            }
        }

        let detected = !alert_ids.is_empty();
        let decoy_intercepted = !decoy_ids.is_empty();
        let status = if decoy_intercepted {
            StepStatus::DecoyIntercepted
        } else if detected {
            StepStatus::Detected
        } else {
            StepStatus::Missed
        };

        Ok(EmulatedStep {
            node_id: step_node.id.clone(),
            label: step_node.label.clone(),
            technique,
            assets: assets.into_iter().map(|node| node.id).collect(),
            detected,
            decoy_intercepted,
            status,
            alert_ids: alert_ids.into_iter().collect(),
            decoy_ids: decoy_ids.into_iter().collect(),
        })
    }

    async fn collect_step_assets(&self, step_node: &GraphNode) -> Result<Vec<GraphNode>> {
        let mut seen = BTreeSet::new();
        let mut assets = Vec::new();

        if matches!(step_node.kind, NodeKind::Asset | NodeKind::Identity)
            && seen.insert(step_node.id.clone())
        {
            assets.push(step_node.clone());
        }

        for rel in [graph_relation::INVOLVES, graph_relation::ACTED_ON] {
            let neighbors = self
                .graph
                .neighbors(&step_node.id, Some(rel), Direction::Outgoing)
                .await?;
            for neighbor in neighbors {
                if matches!(neighbor.kind, NodeKind::Asset | NodeKind::Identity)
                    && seen.insert(neighbor.id.clone())
                {
                    assets.push(neighbor);
                }
            }
        }

        if let Some(asset_id) = step_node
            .properties
            .get(property::ASSET_ID)
            .and_then(Value::as_str)
        {
            let target_id = NodeId(asset_id.to_owned());
            if seen.insert(target_id.clone())
                && let Some(node) = self.graph.node(&target_id).await?
            {
                assets.push(node);
            }
        }

        Ok(assets)
    }
}

fn node_is_decoy(node: &GraphNode) -> bool {
    let flag = |key: &str| {
        node.properties
            .get(key)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let source_is_decoy = node
        .properties
        .get(property::SOURCE)
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case("decoy"));
    flag(property::IS_DECOY) || flag(property::DECOY_HIT) || source_is_decoy
}

fn extract_step_technique(node: &GraphNode) -> Option<AttackTechnique> {
    if let Some(value) = node.properties.get(property::ATTACK) {
        if let Ok(technique) = serde_json::from_value::<AttackTechnique>(value.clone()) {
            return Some(technique);
        }
        if let Ok(mut list) = serde_json::from_value::<Vec<AttackTechnique>>(value.clone())
            && !list.is_empty()
        {
            return Some(list.remove(0));
        }
    }

    let technique_id = node
        .properties
        .get(property::TECHNIQUE_ID)
        .and_then(Value::as_str)?
        .trim();
    if technique_id.is_empty() {
        return None;
    }

    let tactic = node
        .properties
        .get(property::TACTIC)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown");
    let name = node
        .properties
        .get(property::TECHNIQUE_NAME)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(technique_id);

    Some(AttackTechnique::new(tactic, technique_id, name))
}

fn extract_alert_technique_ids(alert: &GraphNode) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    if let Some(id) = alert
        .properties
        .get(property::TECHNIQUE_ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        ids.insert(id.to_owned());
    }
    if let Some(value) = alert.properties.get(property::ATTACK) {
        if let Ok(technique) = serde_json::from_value::<AttackTechnique>(value.clone()) {
            ids.insert(technique.technique_id);
        } else if let Ok(list) = serde_json::from_value::<Vec<AttackTechnique>>(value.clone()) {
            for technique in list {
                ids.insert(technique.technique_id);
            }
        }
    }
    ids
}

fn alert_matches_technique(alert: &GraphNode, step_technique_id: Option<&str>) -> bool {
    let Some(expected) = step_technique_id else {
        return true;
    };
    let alert_ids = extract_alert_technique_ids(alert);
    if alert_ids.is_empty() {
        return true;
    }
    alert_ids.contains(expected)
}

fn build_gaps_and_recommendations(
    steps: &[EmulatedStep],
) -> (Vec<AttackTechnique>, Vec<GapRecommendation>) {
    let mut grouped: BTreeMap<String, (AttackTechnique, Vec<NodeId>)> = BTreeMap::new();

    for step in steps {
        if step.status != StepStatus::Missed {
            continue;
        }
        let technique = step.technique.clone().unwrap_or_else(|| {
            AttackTechnique::new("unknown", "UNMAPPED", "Unmapped emulated activity")
        });
        grouped
            .entry(technique.technique_id.clone())
            .and_modify(|(_, nodes)| nodes.push(step.node_id.clone()))
            .or_insert_with(|| (technique, vec![step.node_id.clone()]));
    }

    let missed_techniques: Vec<AttackTechnique> = grouped
        .values()
        .filter(|(technique, _)| technique.technique_id != "UNMAPPED")
        .map(|(technique, _)| technique.clone())
        .collect();

    let mut recommendations: Vec<GapRecommendation> = grouped
        .into_values()
        .map(|(technique, affected_nodes)| make_recommendation(technique, affected_nodes))
        .collect();

    recommendations.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| right.missed_step_count.cmp(&left.missed_step_count))
            .then_with(|| {
                left.technique
                    .technique_id
                    .cmp(&right.technique.technique_id)
            })
    });

    (missed_techniques, recommendations)
}

fn make_recommendation(
    technique: AttackTechnique,
    affected_nodes: Vec<NodeId>,
) -> GapRecommendation {
    let missed_step_count = affected_nodes.len();
    let priority = classify_priority(&technique.tactic, missed_step_count);
    let kind = classify_recommendation_kind(&technique.tactic, missed_step_count);

    let (title, rationale, candidate_artifact) = match kind {
        RecommendationKind::SigmaRule => {
            let title = format!(
                "Add Sigma rule for {} ({})",
                technique.technique_id, technique.name
            );
            let rationale = format!(
                "Emulated tactic `{}` technique {} was missed on {} step(s). A deterministic Sigma rule provides direct Tier 1 coverage.",
                technique.tactic, technique.technique_id, missed_step_count
            );
            let candidate_artifact = format!(
                "title: Detect {name} ({id})\nstatus: experimental\ntags:\n  - attack.{tactic}\n  - attack.{id_lower}\ndetection:\n  selection:\n    technique_id: '{id}'\n  condition: selection\nlevel: {level}",
                name = technique.name,
                id = technique.technique_id,
                tactic = technique.tactic.replace('-', "_"),
                id_lower = technique.technique_id.to_ascii_lowercase(),
                level = priority_sigma_level(priority),
            );
            (title, rationale, candidate_artifact)
        }
        RecommendationKind::VelocityDetector => {
            let title = format!(
                "Add velocity detector for {} ({})",
                technique.technique_id, technique.name
            );
            let rationale = format!(
                "Emulated tactic `{}` technique {} occurred across {} missed step(s). A windowed velocity detector catches repeated or sweep activity with low false positives.",
                technique.tactic, technique.technique_id, missed_step_count
            );
            let threshold = missed_step_count.max(2);
            let candidate_artifact = format!(
                "detector: velocity\ntechnique_id: {id}\ntactic: {tactic}\nwindow_seconds: 300\nthreshold: {threshold}\ngroup_by: [actor, asset]",
                id = technique.technique_id,
                tactic = technique.tactic,
                threshold = threshold,
            );
            (title, rationale, candidate_artifact)
        }
    };

    GapRecommendation {
        priority,
        kind,
        technique,
        missed_step_count,
        affected_nodes,
        title,
        rationale,
        candidate_artifact,
    }
}

fn classify_priority(tactic: &str, missed_step_count: usize) -> RecommendationPriority {
    match tactic {
        "credential-access"
        | "privilege-escalation"
        | "lateral-movement"
        | "exfiltration"
        | "impact" => RecommendationPriority::Critical,
        "defense-evasion" | "execution" | "persistence" | "command-and-control" | "collection" => {
            if missed_step_count >= 2 {
                RecommendationPriority::Critical
            } else {
                RecommendationPriority::High
            }
        }
        "initial-access" | "discovery" | "reconnaissance" => {
            if missed_step_count >= 2 {
                RecommendationPriority::High
            } else {
                RecommendationPriority::Medium
            }
        }
        _ => {
            if missed_step_count >= 2 {
                RecommendationPriority::Medium
            } else {
                RecommendationPriority::Low
            }
        }
    }
}

fn classify_recommendation_kind(tactic: &str, missed_step_count: usize) -> RecommendationKind {
    if matches!(tactic, "discovery" | "reconnaissance" | "exfiltration") || missed_step_count >= 2 {
        RecommendationKind::VelocityDetector
    } else {
        RecommendationKind::SigmaRule
    }
}

fn priority_sigma_level(priority: RecommendationPriority) -> &'static str {
    match priority {
        RecommendationPriority::Critical => "critical",
        RecommendationPriority::High => "high",
        RecommendationPriority::Medium => "medium",
        RecommendationPriority::Low => "low",
    }
}

#[cfg(test)]
mod tests {
    use aegis_contracts::common::{DetectionId, EntityKind, EntityRef};
    use aegis_contracts::graph::GraphEdge;
    use aegis_testkit::MemoryGraph;
    use serde_json::json;

    use super::*;

    fn make_node(id: NodeId, kind: NodeKind, label: &str) -> GraphNode {
        GraphNode {
            id,
            kind,
            label: label.to_owned(),
            properties: BTreeMap::new(),
            updated_at: Utc::now(),
        }
    }

    fn make_step_node(
        id: &str,
        label: &str,
        tactic: &str,
        technique_id: &str,
        name: &str,
    ) -> GraphNode {
        let mut node = make_node(NodeId(id.to_owned()), NodeKind::Finding, label);
        node.properties
            .insert(property::TACTIC.to_owned(), json!(tactic));
        node.properties
            .insert(property::TECHNIQUE_ID.to_owned(), json!(technique_id));
        node.properties
            .insert(property::TECHNIQUE_NAME.to_owned(), json!(name));
        node
    }

    fn make_alert_node(label: &str, technique_id: Option<&str>, is_decoy: bool) -> GraphNode {
        let mut node = make_node(
            NodeId::for_detection(DetectionId::new()),
            NodeKind::Alert,
            label,
        );
        if let Some(id) = technique_id {
            node.properties
                .insert(property::TECHNIQUE_ID.to_owned(), json!(id));
        }
        if is_decoy {
            node.properties
                .insert(property::DECOY_HIT.to_owned(), json!(true));
            node.properties
                .insert(property::SOURCE.to_owned(), json!("decoy"));
        }
        node
    }

    #[tokio::test]
    async fn returns_not_found_for_missing_run_node() {
        let graph = Arc::new(MemoryGraph::default());
        let analyzer = PurpleDiffAnalyzer::new(graph);

        let error = analyzer
            .analyze_run(&run_node_id("missing"))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::NotFound(_)));
    }

    #[tokio::test]
    async fn full_coverage_reports_100_percent_and_no_recommendations() {
        let graph = Arc::new(MemoryGraph::default());
        let run_id = run_node_id("q4-full");
        graph
            .upsert_node(make_node(run_id.clone(), NodeKind::Finding, "Q4 Emulation"))
            .await
            .unwrap();

        let host = GraphNode::from_entity(&EntityRef::new(EntityKind::Host, "srv-01"));
        graph.upsert_node(host.clone()).await.unwrap();

        let step_1 = make_step_node(
            "step:1",
            "Credential addition check",
            "privilege-escalation",
            "T1098.001",
            "Additional Cloud Credentials",
        );
        let step_2 = make_step_node(
            "step:2",
            "Command execution check",
            "execution",
            "T1059.001",
            "PowerShell",
        );
        let alert_1 = make_alert_node("Alert T1098.001", Some("T1098.001"), false);
        let alert_2 = make_alert_node("Alert T1059.001", Some("T1059.001"), false);

        for node in [&step_1, &step_2, &alert_1, &alert_2] {
            graph.upsert_node(node.clone()).await.unwrap();
        }

        // Chain: run -> step_1 -> step_2, with direct detected_by on step_1 and asset-level on step_2.
        graph
            .upsert_edge(GraphEdge::new(
                run_id.clone(),
                relation::EXPLORED_PATH,
                step_1.id.clone(),
            ))
            .await
            .unwrap();
        graph
            .upsert_edge(GraphEdge::new(
                step_1.id.clone(),
                relation::EXPLORED_PATH,
                step_2.id.clone(),
            ))
            .await
            .unwrap();
        graph
            .upsert_edge(GraphEdge::new(
                step_1.id.clone(),
                relation::DETECTED_BY,
                alert_1.id.clone(),
            ))
            .await
            .unwrap();
        graph
            .upsert_edge(GraphEdge::new(
                step_2.id.clone(),
                graph_relation::INVOLVES,
                host.id.clone(),
            ))
            .await
            .unwrap();
        graph
            .upsert_edge(GraphEdge::new(
                host.id.clone(),
                relation::DETECTED_BY,
                alert_2.id.clone(),
            ))
            .await
            .unwrap();

        let analyzer = PurpleDiffAnalyzer::new(graph);
        let report = analyzer.analyze_run(&run_id).await.unwrap();

        assert_eq!(report.total_steps, 2);
        assert_eq!(report.detected_steps, 2);
        assert_eq!(report.decoy_intercepted_steps, 0);
        assert_eq!(report.missed_steps, 0);
        assert!((report.coverage_percent - 100.0).abs() < f64::EPSILON);
        assert!(report.missed_techniques.is_empty());
        assert!(report.recommendations.is_empty());
    }

    #[tokio::test]
    async fn partial_coverage_identifies_missed_techniques_and_prioritizes_recommendations() {
        let graph = Arc::new(MemoryGraph::default());
        let run_id = run_node_id("q4-partial");
        graph
            .upsert_node(make_node(
                run_id.clone(),
                NodeKind::Finding,
                "Q4 Partial Emulation",
            ))
            .await
            .unwrap();

        let step_detected = make_step_node(
            "step:detected",
            "Valid accounts check",
            "initial-access",
            "T1078",
            "Valid Accounts",
        );
        let step_missed_priv = make_step_node(
            "step:missed-priv",
            "Cloud cred add",
            "privilege-escalation",
            "T1098.001",
            "Additional Cloud Credentials",
        );
        let step_missed_disc_1 = make_step_node(
            "step:missed-disc-1",
            "Directory sweep A",
            "discovery",
            "T1087.004",
            "Cloud Account Discovery",
        );
        let step_missed_disc_2 = make_step_node(
            "step:missed-disc-2",
            "Directory sweep B",
            "discovery",
            "T1087.004",
            "Cloud Account Discovery",
        );
        let alert = make_alert_node("Valid account alert", Some("T1078"), false);

        for node in [
            &step_detected,
            &step_missed_priv,
            &step_missed_disc_1,
            &step_missed_disc_2,
            &alert,
        ] {
            graph.upsert_node(node.clone()).await.unwrap();
        }

        for step in [
            &step_detected,
            &step_missed_priv,
            &step_missed_disc_1,
            &step_missed_disc_2,
        ] {
            graph
                .upsert_edge(GraphEdge::new(
                    run_id.clone(),
                    relation::EXPLORED_PATH,
                    step.id.clone(),
                ))
                .await
                .unwrap();
        }
        graph
            .upsert_edge(GraphEdge::new(
                step_detected.id.clone(),
                relation::DETECTED_BY,
                alert.id.clone(),
            ))
            .await
            .unwrap();

        let analyzer = PurpleDiffAnalyzer::new(graph);
        let report = analyzer.analyze_run(&run_id).await.unwrap();

        assert_eq!(report.total_steps, 4);
        assert_eq!(report.detected_steps, 1);
        assert_eq!(report.decoy_intercepted_steps, 0);
        assert_eq!(report.missed_steps, 3);
        assert!((report.coverage_percent - 25.0).abs() < f64::EPSILON);

        let missed_ids: Vec<&str> = report
            .missed_techniques
            .iter()
            .map(|tech| tech.technique_id.as_str())
            .collect();
        assert_eq!(missed_ids, vec!["T1087.004", "T1098.001"]);

        assert_eq!(report.recommendations.len(), 2);
        // Privilege escalation (Critical, SigmaRule) comes before Discovery (High, VelocityDetector).
        assert_eq!(
            report.recommendations[0].priority,
            RecommendationPriority::Critical
        );
        assert_eq!(
            report.recommendations[0].kind,
            RecommendationKind::SigmaRule
        );
        assert_eq!(
            report.recommendations[0].technique.technique_id,
            "T1098.001"
        );
        assert!(
            report.recommendations[0]
                .candidate_artifact
                .contains("attack.t1098.001")
        );

        assert_eq!(
            report.recommendations[1].priority,
            RecommendationPriority::High
        );
        assert_eq!(
            report.recommendations[1].kind,
            RecommendationKind::VelocityDetector
        );
        assert_eq!(
            report.recommendations[1].technique.technique_id,
            "T1087.004"
        );
        assert_eq!(report.recommendations[1].missed_step_count, 2);
        assert!(
            report.recommendations[1]
                .candidate_artifact
                .contains("detector: velocity")
        );
    }

    #[tokio::test]
    async fn decoy_hits_count_toward_coverage_and_are_tracked_separately() {
        let graph = Arc::new(MemoryGraph::default());
        let run_id = run_node_id("q4-decoy");
        graph
            .upsert_node(make_node(
                run_id.clone(),
                NodeKind::Finding,
                "Q4 Decoy Validation",
            ))
            .await
            .unwrap();

        let mut canary_secret =
            GraphNode::from_entity(&EntityRef::new(EntityKind::Secret, "canary-api-key"));
        canary_secret
            .properties
            .insert(property::IS_DECOY.to_owned(), json!(true));
        graph.upsert_node(canary_secret.clone()).await.unwrap();

        let step_decoy_asset = make_step_node(
            "step:decoy-asset",
            "Read canary secret",
            "credential-access",
            "T1552.001",
            "Credentials In Files",
        );
        let step_decoy_alert = make_step_node(
            "step:decoy-alert",
            "Probe honeypot port",
            "discovery",
            "T1046",
            "Network Service Discovery",
        );
        let step_missed = make_step_node(
            "step:missed",
            "Unobserved lateral move",
            "lateral-movement",
            "T1021.004",
            "SSH",
        );
        let decoy_alert = make_alert_node("Honeypot port hit", Some("T1046"), true);

        for node in [
            &step_decoy_asset,
            &step_decoy_alert,
            &step_missed,
            &decoy_alert,
        ] {
            graph.upsert_node(node.clone()).await.unwrap();
        }

        for step in [&step_decoy_asset, &step_decoy_alert, &step_missed] {
            graph
                .upsert_edge(GraphEdge::new(
                    run_id.clone(),
                    relation::EXPLORED_PATH,
                    step.id.clone(),
                ))
                .await
                .unwrap();
        }

        // Step 1 touches a decoy asset via `involves`.
        graph
            .upsert_edge(GraphEdge::new(
                step_decoy_asset.id.clone(),
                graph_relation::INVOLVES,
                canary_secret.id.clone(),
            ))
            .await
            .unwrap();

        // Step 2 triggers a decoy alert via `detected_by`.
        graph
            .upsert_edge(GraphEdge::new(
                step_decoy_alert.id.clone(),
                relation::DETECTED_BY,
                decoy_alert.id.clone(),
            ))
            .await
            .unwrap();

        let analyzer = PurpleDiffAnalyzer::new(graph);
        let report = analyzer.analyze_run(&run_id).await.unwrap();

        assert_eq!(report.total_steps, 3);
        assert_eq!(report.detected_steps, 1);
        assert_eq!(report.decoy_intercepted_steps, 2);
        assert_eq!(report.missed_steps, 1);
        assert!(((report.coverage_percent - (200.0 / 3.0)).abs()) < 1e-9);
        assert_eq!(report.missed_techniques.len(), 1);
        assert_eq!(report.missed_techniques[0].technique_id, "T1021.004");
        assert_eq!(report.recommendations.len(), 1);
        assert_eq!(
            report.recommendations[0].priority,
            RecommendationPriority::Critical
        );
    }

    #[tokio::test]
    async fn asset_alert_for_different_technique_does_not_mask_gap() {
        let graph = Arc::new(MemoryGraph::default());
        let run_id = run_node_id("q4-mismatch");
        graph
            .upsert_node(make_node(
                run_id.clone(),
                NodeKind::Finding,
                "Technique Mismatch Run",
            ))
            .await
            .unwrap();

        let host = GraphNode::from_entity(&EntityRef::new(EntityKind::Host, "srv-02"));
        let step = make_step_node(
            "step:exec",
            "Script execution",
            "execution",
            "T1059.004",
            "Unix Shell",
        );
        let unrelated_alert = make_alert_node("SSH login alert", Some("T1078"), false);

        for node in [&host, &step, &unrelated_alert] {
            graph.upsert_node(node.clone()).await.unwrap();
        }
        graph
            .upsert_edge(GraphEdge::new(
                run_id.clone(),
                relation::EXPLORED_PATH,
                step.id.clone(),
            ))
            .await
            .unwrap();
        graph
            .upsert_edge(GraphEdge::new(
                step.id.clone(),
                graph_relation::INVOLVES,
                host.id.clone(),
            ))
            .await
            .unwrap();
        graph
            .upsert_edge(GraphEdge::new(
                host.id.clone(),
                relation::DETECTED_BY,
                unrelated_alert.id.clone(),
            ))
            .await
            .unwrap();

        let analyzer = PurpleDiffAnalyzer::new(graph);
        let report = analyzer.analyze_run(&run_id).await.unwrap();

        assert_eq!(report.total_steps, 1);
        assert_eq!(report.detected_steps, 0);
        assert_eq!(report.missed_steps, 1);
        assert!((report.coverage_percent - 0.0).abs() < f64::EPSILON);
    }
}
