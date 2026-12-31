//! Integration tests for SARIF 2.1.0 ingestion and proof-carrying evidence bundles.

use aegis_contracts::common::{EntityKind, EntityRef};
use aegis_contracts::graph::{DefensiveGraph, Direction, GraphEdge, GraphNode, NodeId, NodeKind};
use aegis_share::ShareError;
use aegis_share::bundle::{
    MANIFEST_FILE_NAME, ManifestEntry, ProofArtifact, ProofBundle, verify_bundle,
};
use aegis_share::sarif::{SARIF_VERSION, SarifLog, ingest_sarif_into_graph, surface_relation};
use aegis_testkit::MemoryGraph;
use chrono::{TimeZone, Utc};
use serde_json::json;

#[tokio::test]
async fn end_to_end_sarif_ingestion_purple_team_relations_and_proof_bundle() {
    let sarif_json = json!({
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Shannon",
                        "version": "2.0.0",
                        "rules": [
                            {
                                "id": "SHANNON-AUTH-001",
                                "shortDescription": { "text": "Broken object level authorization" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": {
                                    "cwe": "CWE-639",
                                    "cvss": 8.6
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "SHANNON-AUTH-001",
                        "message": { "text": "Endpoint /v1/orders/{id} leaks cross-tenant records" },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "services/orders/handler.rs" },
                                    "region": { "startLine": 88 }
                                }
                            }
                        ]
                    }
                ]
            }
        ]
    })
    .to_string();

    // Parse and verify SARIF log directly.
    let parsed = SarifLog::from_json(&sarif_json).unwrap();
    let findings = parsed.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].cwe.as_deref(), Some("CWE-639"));
    assert_eq!(findings[0].cvss, Some(8.6));

    // Ingest into in-memory DefensiveGraph.
    let graph = MemoryGraph::default();
    let asset = EntityRef::new(EntityKind::Host, "orders-api-staging");
    let summary = ingest_sarif_into_graph(&graph, &sarif_json, &asset, "staging")
        .await
        .unwrap();
    assert_eq!(summary.findings_imported, 1);
    assert_eq!(summary.edges_created, 1);

    let finding_id = summary.finding_node_ids[0].clone();
    let now = Utc.with_ymd_and_hms(2026, 12, 31, 15, 0, 0).unwrap();

    // Record additional purple-team surface relations on the same graph.
    let proof_node = GraphNode {
        id: NodeId("finding:proof:bundle-001".to_owned()),
        kind: NodeKind::Finding,
        label: "Proof bundle bundle-001".to_owned(),
        properties: Default::default(),
        updated_at: now,
    };
    let alert_node = GraphNode {
        id: NodeId("alert:det-001".to_owned()),
        kind: NodeKind::Alert,
        label: "Cross-tenant access detection".to_owned(),
        properties: Default::default(),
        updated_at: now,
    };
    graph.upsert_node(proof_node.clone()).await.unwrap();
    graph.upsert_node(alert_node.clone()).await.unwrap();

    graph
        .upsert_edge(GraphEdge::new(
            finding_id.clone(),
            surface_relation::VERIFIED_BY,
            proof_node.id.clone(),
        ))
        .await
        .unwrap();
    graph
        .upsert_edge(GraphEdge::new(
            finding_id.clone(),
            surface_relation::DETECTED_BY,
            alert_node.id.clone(),
        ))
        .await
        .unwrap();
    graph
        .upsert_edge(GraphEdge::new(
            summary.target_asset.clone(),
            surface_relation::EXPLORED_PATH,
            finding_id.clone(),
        ))
        .await
        .unwrap();

    let verified = graph
        .neighbors(
            &finding_id,
            Some(surface_relation::VERIFIED_BY),
            Direction::Outgoing,
        )
        .await
        .unwrap();
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].id, proof_node.id);

    // Build an ARTEX-style proof-carrying evidence bundle for the finding.
    let sarif_artifact = ProofArtifact::from_text(
        "reports/shannon.sarif.json",
        "application/sarif+json",
        &sarif_json,
    )
    .unwrap();
    let trace_artifact = ProofArtifact::from_text(
        "traces/verification.http",
        "text/plain",
        "GET /v1/orders/42 HTTP/1.1\nX-Api-Key: secret-value-999\n",
    )
    .unwrap();
    let bundle = ProofBundle::new(
        "bundle-001",
        "staging",
        now,
        vec![trace_artifact, sarif_artifact],
    )
    .unwrap();

    // Manifest entries are typed as bundle::ManifestEntry and sorted by path.
    let entries: &[ManifestEntry] = &bundle.manifest;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "reports/shannon.sarif.json");
    assert_eq!(entries[1].path, "traces/verification.http");

    // Secrets were redacted before hashing.
    let stored_trace = std::str::from_utf8(&bundle.artifacts[1].content).unwrap();
    assert!(!stored_trace.contains("secret-value-999"));
    assert!(stored_trace.contains("[secret removed]"));

    // Verify bundle and canonical MANIFEST.sha256.
    verify_bundle(&bundle).unwrap();
    let manifest_text = bundle.render_manifest_sha256();
    bundle.verify_against_manifest_text(&manifest_text).unwrap();

    // Tampering with an artifact is detected.
    let mut tampered = bundle.clone();
    tampered.artifacts[0].content.push(b'\n');
    let error = verify_bundle(&tampered).unwrap_err();
    assert!(matches!(error, ShareError::Manifest { .. }), "{error}");
    assert_eq!(MANIFEST_FILE_NAME, "MANIFEST.sha256");
}
