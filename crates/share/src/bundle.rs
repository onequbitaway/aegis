//! ARTEX-style Proof-Carrying Evidence Bundles.
//!
//! A [`ProofBundle`] groups assessment artifacts (such as SARIF reports, sanitized HTTP
//! traces, and verification summaries) with deterministic SHA-256 digests and a canonical
//! `MANIFEST.sha256` file. Text and JSON artifacts are scrubbed with the crate secret
//! redactor before hashing.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::ShareError;
use crate::secrets::scrub_secrets;
use crate::text::{json_pretty, serialize_time};

/// The canonical file name of the bundle hash manifest.
pub const MANIFEST_FILE_NAME: &str = "MANIFEST.sha256";

/// One artifact stored inside a [`ProofBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofArtifact {
    /// Canonical relative path inside the bundle, for example `reports/sarif.json`.
    pub path: String,
    /// Media type of the artifact, for example `application/sarif+json` or `text/plain`.
    pub media_type: String,
    /// Raw artifact bytes. Text and JSON constructors redact secrets before storing bytes.
    pub content: Vec<u8>,
}

impl ProofArtifact {
    /// Builds a text artifact after validating `path` and redacting secrets from `text`.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::InvalidOption`] if `path` or `media_type` is not valid.
    pub fn from_text(
        path: impl Into<String>,
        media_type: impl Into<String>,
        text: &str,
    ) -> Result<Self, ShareError> {
        let path = validate_artifact_path(&path.into())?;
        let media_type = validate_media_type(&media_type.into())?;
        let scrubbed = scrub_secrets(text);
        Ok(Self {
            path,
            media_type,
            content: scrubbed.into_bytes(),
        })
    }

    /// Builds a JSON artifact after validating `path`, redacting secrets in all string
    /// values, and encoding canonical printable-ASCII JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::InvalidOption`] if `path` is not valid.
    pub fn from_json(path: impl Into<String>, value: &Value) -> Result<Self, ShareError> {
        let path = validate_artifact_path(&path.into())?;
        let scrubbed = scrub_json_value(value);
        let encoded = json_pretty(&scrubbed);
        Ok(Self {
            path,
            media_type: "application/json".to_owned(),
            content: encoded.into_bytes(),
        })
    }

    /// Builds an artifact from raw bytes.
    ///
    /// If `media_type` is a text or JSON media type and `content` is valid UTF-8, secrets
    /// are redacted automatically. Binary media types are stored as provided.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::InvalidOption`] if `path` or `media_type` is not valid.
    pub fn from_bytes(
        path: impl Into<String>,
        media_type: impl Into<String>,
        content: Vec<u8>,
    ) -> Result<Self, ShareError> {
        let path = validate_artifact_path(&path.into())?;
        let media_type = validate_media_type(&media_type.into())?;
        let content = if is_text_media_type(&media_type)
            && let Ok(text) = std::str::from_utf8(&content)
        {
            scrub_secrets(text).into_bytes()
        } else {
            content
        };
        Ok(Self {
            path,
            media_type,
            content,
        })
    }

    /// Returns the SHA-256 digest of [`content`](Self::content) as lower-case hexadecimal.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        sha256_hex(&self.content)
    }

    /// Returns the byte length of [`content`](Self::content).
    #[must_use]
    pub fn bytes(&self) -> u64 {
        u64::try_from(self.content.len()).unwrap_or(u64::MAX)
    }
}

/// One integrity record in a [`ProofBundle`] manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    /// Canonical relative artifact path.
    pub path: String,
    /// Media type of the artifact.
    pub media_type: String,
    /// Byte length of the artifact content.
    pub bytes: u64,
    /// Lower-case hexadecimal SHA-256 digest of the artifact content.
    pub sha256: String,
}

impl ManifestEntry {
    /// Formats this entry as one canonical `MANIFEST.sha256` line (`<sha256>  <path>`).
    #[must_use]
    pub fn to_manifest_line(&self) -> String {
        format!("{}  {}", self.sha256, self.path)
    }
}

/// A deterministic, hash-verified ARTEX-style proof-carrying evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofBundle {
    /// Stable identifier of the bundle.
    pub bundle_id: String,
    /// Environment tier where the evidence was collected, for example `staging`.
    pub environment_tier: String,
    /// Creation timestamp in UTC.
    #[serde(serialize_with = "serialize_time")]
    pub created_at: DateTime<Utc>,
    /// Artifacts in canonical sorted `path` order.
    pub artifacts: Vec<ProofArtifact>,
    /// Manifest entries in canonical sorted `path` order.
    pub manifest: Vec<ManifestEntry>,
    /// Lower-case hexadecimal SHA-256 digest of the rendered `MANIFEST.sha256` file.
    pub manifest_sha256: String,
}

impl ProofBundle {
    /// Builds a deterministic [`ProofBundle`] from `artifacts`.
    ///
    /// Artifacts are sorted by `path`, hashed with SHA-256, and sealed with a canonical
    /// `MANIFEST.sha256` digest.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::InvalidOption`] if `bundle_id` or `environment_tier` is
    /// empty, if any artifact path is invalid, or if two artifacts share the same path.
    pub fn new(
        bundle_id: impl Into<String>,
        environment_tier: impl Into<String>,
        created_at: DateTime<Utc>,
        mut artifacts: Vec<ProofArtifact>,
    ) -> Result<Self, ShareError> {
        let bundle_id = bundle_id.into().trim().to_owned();
        if bundle_id.is_empty() {
            return Err(ShareError::option("bundle_id", "must not be empty"));
        }
        let environment_tier = environment_tier.into().trim().to_owned();
        if environment_tier.is_empty() {
            return Err(ShareError::option("environment_tier", "must not be empty"));
        }

        let mut seen_paths = BTreeSet::new();
        for artifact in &artifacts {
            let validated = validate_artifact_path(&artifact.path)?;
            let _ = validate_media_type(&artifact.media_type)?;
            if !seen_paths.insert(validated) {
                return Err(ShareError::option(
                    "artifacts",
                    format!("duplicate artifact path '{}'", artifact.path),
                ));
            }
        }

        artifacts.sort_by(|left, right| left.path.cmp(&right.path));

        let manifest: Vec<ManifestEntry> = artifacts
            .iter()
            .map(|artifact| ManifestEntry {
                path: artifact.path.clone(),
                media_type: artifact.media_type.clone(),
                bytes: artifact.bytes(),
                sha256: artifact.sha256_hex(),
            })
            .collect();

        let manifest_text = render_entries(&manifest);
        let manifest_sha256 = sha256_hex(manifest_text.as_bytes());

        Ok(Self {
            bundle_id,
            environment_tier,
            created_at,
            artifacts,
            manifest,
            manifest_sha256,
        })
    }

    /// Renders the canonical `MANIFEST.sha256` file content.
    ///
    /// Each line has the form `<sha256>  <path>\n` sorted by `path`.
    #[must_use]
    pub fn render_manifest_sha256(&self) -> String {
        render_entries(&self.manifest)
    }

    /// Parses a `MANIFEST.sha256` text file into `(sha256, path)` pairs.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::Manifest`] if any line is malformed, contains a non-SHA-256
    /// digest, contains an invalid path, or repeats a path.
    pub fn parse_manifest_sha256(text: &str) -> Result<Vec<(String, String)>, ShareError> {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();

        for (index, line) in text.lines().enumerate() {
            let line_number = index + 1;
            let Some((digest, path)) = line.split_once("  ") else {
                return Err(ShareError::manifest(
                    MANIFEST_FILE_NAME,
                    format!("line {line_number} does not use '<sha256>  <path>' format"),
                ));
            };
            if !is_valid_sha256_hex(digest) {
                return Err(ShareError::manifest(
                    MANIFEST_FILE_NAME,
                    format!("line {line_number} has an invalid SHA-256 digest"),
                ));
            }
            let valid_path = validate_artifact_path(path).map_err(|_| {
                ShareError::manifest(
                    MANIFEST_FILE_NAME,
                    format!("line {line_number} has an invalid artifact path"),
                )
            })?;
            if !seen.insert(valid_path.clone()) {
                return Err(ShareError::manifest(
                    &valid_path,
                    "duplicate path in MANIFEST.sha256",
                ));
            }
            entries.push((digest.to_ascii_lowercase(), valid_path));
        }

        Ok(entries)
    }

    /// Verifies the internal integrity of this bundle.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::Manifest`] if any artifact, manifest entry, or the manifest
    /// digest fails verification.
    pub fn verify(&self) -> Result<(), ShareError> {
        verify_bundle(self)
    }

    /// Verifies the bundle artifacts against an external `MANIFEST.sha256` text file.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::Manifest`] if the manifest text is malformed, has a
    /// different set of paths, or disagrees with any artifact digest or the bundle
    /// `manifest_sha256`.
    pub fn verify_against_manifest_text(&self, manifest_text: &str) -> Result<(), ShareError> {
        verify_bundle(self)?;
        let parsed = Self::parse_manifest_sha256(manifest_text)?;
        if parsed.len() != self.artifacts.len() {
            return Err(ShareError::manifest(
                MANIFEST_FILE_NAME,
                format!(
                    "manifest lists {} artifacts and bundle has {}",
                    parsed.len(),
                    self.artifacts.len()
                ),
            ));
        }
        for ((digest, path), artifact) in parsed.iter().zip(&self.artifacts) {
            if path != &artifact.path {
                return Err(ShareError::manifest(
                    path,
                    format!(
                        "manifest expects '{}' at this position, found '{}'",
                        path, artifact.path
                    ),
                ));
            }
            if artifact.sha256_hex() != *digest {
                return Err(ShareError::manifest(
                    &artifact.path,
                    "the SHA-256 of the artifact does not match MANIFEST.sha256",
                ));
            }
        }
        if sha256_hex(manifest_text.as_bytes()) != self.manifest_sha256.to_ascii_lowercase() {
            return Err(ShareError::manifest(
                MANIFEST_FILE_NAME,
                "the SHA-256 of MANIFEST.sha256 does not match manifest_sha256",
            ));
        }
        Ok(())
    }

    /// Serializes the bundle metadata and manifest to printable-ASCII JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::Encode`] if serialization fails.
    pub fn to_json_string(&self) -> Result<String, ShareError> {
        let value = serde_json::to_value(self)
            .map_err(|error| ShareError::encode("proof bundle", error))?;
        Ok(json_pretty(&value))
    }
}

/// Verifies the integrity of a [`ProofBundle`].
///
/// Checks artifact and manifest counts, canonical path ordering and validity, byte
/// lengths, per-artifact SHA-256 digests, and the top-level `MANIFEST.sha256` digest.
///
/// # Errors
///
/// Returns [`ShareError::Manifest`] on the first integrity mismatch found.
pub fn verify_bundle(bundle: &ProofBundle) -> Result<(), ShareError> {
    if bundle.artifacts.len() != bundle.manifest.len() {
        return Err(ShareError::manifest(
            MANIFEST_FILE_NAME,
            format!(
                "bundle has {} artifacts and {} manifest entries",
                bundle.artifacts.len(),
                bundle.manifest.len()
            ),
        ));
    }

    let mut previous_path: Option<&str> = None;
    for (artifact, entry) in bundle.artifacts.iter().zip(&bundle.manifest) {
        if validate_artifact_path(&artifact.path).is_err() {
            return Err(ShareError::manifest(
                &artifact.path,
                "artifact path is not valid",
            ));
        }
        if let Some(previous) = previous_path
            && artifact.path.as_str() <= previous
        {
            return Err(ShareError::manifest(
                &artifact.path,
                "artifacts are not in strictly sorted canonical path order",
            ));
        }
        previous_path = Some(&artifact.path);

        if artifact.path != entry.path {
            return Err(ShareError::manifest(
                &entry.path,
                format!(
                    "artifact path '{}' does not match manifest entry",
                    artifact.path
                ),
            ));
        }
        if artifact.media_type != entry.media_type {
            return Err(ShareError::manifest(
                &entry.path,
                "artifact media_type does not match manifest entry",
            ));
        }
        let actual_bytes = artifact.bytes();
        if actual_bytes != entry.bytes {
            return Err(ShareError::manifest(
                &entry.path,
                format!(
                    "artifact has {actual_bytes} bytes and manifest gives {}",
                    entry.bytes
                ),
            ));
        }
        if !is_valid_sha256_hex(&entry.sha256)
            || artifact.sha256_hex() != entry.sha256.to_ascii_lowercase()
        {
            return Err(ShareError::manifest(
                &entry.path,
                "the SHA-256 of the artifact does not match the manifest",
            ));
        }
    }

    let rendered = bundle.render_manifest_sha256();
    if !is_valid_sha256_hex(&bundle.manifest_sha256)
        || sha256_hex(rendered.as_bytes()) != bundle.manifest_sha256.to_ascii_lowercase()
    {
        return Err(ShareError::manifest(
            MANIFEST_FILE_NAME,
            "the SHA-256 of MANIFEST.sha256 does not match manifest_sha256",
        ));
    }

    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn render_entries(entries: &[ManifestEntry]) -> String {
    let mut output = String::new();
    for entry in entries {
        output.push_str(&entry.to_manifest_line());
        output.push('\n');
    }
    output
}

fn is_valid_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_artifact_path(path: &str) -> Result<String, ShareError> {
    if path.is_empty() {
        return Err(ShareError::option("path", "must not be empty"));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return Err(ShareError::option(
            "path",
            "must be a relative POSIX path without leading or trailing slashes",
        ));
    }
    if path.chars().any(char::is_control) {
        return Err(ShareError::option(
            "path",
            "must not contain control characters",
        ));
    }
    if path == MANIFEST_FILE_NAME {
        return Err(ShareError::option(
            "path",
            "MANIFEST.sha256 is reserved for the bundle manifest",
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ShareError::option(
                "path",
                "must not contain empty, '.', or '..' path segments",
            ));
        }
    }
    Ok(path.to_owned())
}

fn validate_media_type(media_type: &str) -> Result<String, ShareError> {
    let trimmed = media_type.trim();
    if trimmed.is_empty() || !trimmed.contains('/') {
        return Err(ShareError::option(
            "media_type",
            "must be a valid MIME type such as 'application/json'",
        ));
    }
    Ok(trimmed.to_owned())
}

fn is_text_media_type(media_type: &str) -> bool {
    let lower = media_type.to_ascii_lowercase();
    lower.starts_with("text/")
        || lower == "application/json"
        || lower.ends_with("+json")
        || lower == "application/xml"
        || lower.ends_with("+xml")
        || lower == "application/yaml"
}

fn scrub_json_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(scrub_secrets(text)),
        Value::Array(items) => Value::Array(items.iter().map(scrub_json_value).collect()),
        Value::Object(entries) => {
            let mut scrubbed = Map::new();
            for (key, item) in entries {
                scrubbed.insert(key.clone(), scrub_json_value(item));
            }
            Value::Object(scrubbed)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    fn fixed_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap()
    }

    fn sample_bundle() -> ProofBundle {
        let trace = ProofArtifact::from_text(
            "traces/http.log",
            "text/plain",
            "GET /api/login HTTP/1.1\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl\n",
        )
        .unwrap();
        let summary = ProofArtifact::from_json(
            "reports/summary.json",
            &json!({
                "tool": "Shannon",
                "api_key": "sk-1234567890ABCDEFGHIJ",
                "verified": true
            }),
        )
        .unwrap();
        let screenshot = ProofArtifact::from_bytes(
            "media/proof.png",
            "image/png",
            vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        )
        .unwrap();

        ProofBundle::new(
            "bundle-2026-001",
            "staging",
            fixed_time(),
            vec![trace, summary, screenshot],
        )
        .unwrap()
    }

    #[test]
    fn builds_deterministic_bundle_and_canonical_manifest_regardless_of_input_order() {
        let bundle_a = sample_bundle();
        let reversed: Vec<ProofArtifact> = bundle_a.artifacts.iter().rev().cloned().collect();
        let bundle_b =
            ProofBundle::new("bundle-2026-001", "staging", fixed_time(), reversed).unwrap();

        assert_eq!(bundle_a.artifacts, bundle_b.artifacts);
        assert_eq!(bundle_a.manifest, bundle_b.manifest);
        assert_eq!(bundle_a.manifest_sha256, bundle_b.manifest_sha256);
        assert_eq!(
            bundle_a.render_manifest_sha256(),
            bundle_b.render_manifest_sha256()
        );

        let paths: Vec<&str> = bundle_a
            .manifest
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec!["media/proof.png", "reports/summary.json", "traces/http.log"]
        );

        let manifest_text = bundle_a.render_manifest_sha256();
        let parsed = ProofBundle::parse_manifest_sha256(&manifest_text).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].1, "media/proof.png");
        assert_eq!(parsed[0].0, bundle_a.manifest[0].sha256);

        verify_bundle(&bundle_a).unwrap();
        bundle_a
            .verify_against_manifest_text(&manifest_text)
            .unwrap();
    }

    #[test]
    fn redacts_secrets_in_text_json_and_utf8_bytes_artifacts() {
        let bundle = sample_bundle();

        let trace = bundle
            .artifacts
            .iter()
            .find(|artifact| artifact.path == "traces/http.log")
            .unwrap();
        let trace_text = std::str::from_utf8(&trace.content).unwrap();
        assert!(!trace_text.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(trace_text.contains("Authorization: Bearer [secret removed]"));

        let summary = bundle
            .artifacts
            .iter()
            .find(|artifact| artifact.path == "reports/summary.json")
            .unwrap();
        let summary_text = std::str::from_utf8(&summary.content).unwrap();
        assert!(!summary_text.contains("sk-1234567890ABCDEFGHIJ"));
        assert!(summary_text.contains("[secret removed]"));

        let sarif_bytes = ProofArtifact::from_bytes(
            "reports/scan.sarif",
            "application/sarif+json",
            b"{\"note\":\"password=hunter2\"}".to_vec(),
        )
        .unwrap();
        let sarif_text = std::str::from_utf8(&sarif_bytes.content).unwrap();
        assert!(!sarif_text.contains("hunter2"));
        assert!(sarif_text.contains("[secret removed]"));

        // Binary artifacts keep their exact bytes.
        let png = bundle
            .artifacts
            .iter()
            .find(|artifact| artifact.path == "media/proof.png")
            .unwrap();
        assert_eq!(
            png.content,
            vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
        );
    }

    #[test]
    fn detects_tampering_across_artifacts_manifest_entries_and_manifest_file() {
        let bundle = sample_bundle();

        // 1. Tampered artifact bytes (same length, different hash).
        let mut modified_content = bundle.clone();
        modified_content.artifacts[0].content[0] ^= 0xFF;
        let error = verify_bundle(&modified_content).unwrap_err();
        assert!(
            matches!(&error, ShareError::Manifest { item, reason }
                if item == "media/proof.png" && reason.contains("SHA-256")),
            "{error}"
        );

        // 2. Tampered artifact length.
        let mut extended = bundle.clone();
        extended.artifacts[1].content.push(b' ');
        let error = verify_bundle(&extended).unwrap_err();
        assert!(
            matches!(&error, ShareError::Manifest { item, reason }
                if item == "reports/summary.json" && reason.contains("bytes")),
            "{error}"
        );

        // 3. Missing artifact.
        let mut missing = bundle.clone();
        missing.artifacts.pop();
        let error = verify_bundle(&missing).unwrap_err();
        assert!(
            matches!(&error, ShareError::Manifest { item, reason }
                if item == MANIFEST_FILE_NAME && reason.contains("2 artifacts and 3 manifest")),
            "{error}"
        );

        // 4. Tampered top-level manifest_sha256.
        let mut bad_root = bundle.clone();
        bad_root.manifest_sha256 = "0".repeat(64);
        let error = verify_bundle(&bad_root).unwrap_err();
        assert!(
            matches!(&error, ShareError::Manifest { item, .. } if item == MANIFEST_FILE_NAME),
            "{error}"
        );

        // 5. Tampered external MANIFEST.sha256 text.
        let tampered_text = bundle
            .render_manifest_sha256()
            .replace("media/proof.png", "media/other.png");
        let error = bundle
            .verify_against_manifest_text(&tampered_text)
            .unwrap_err();
        assert!(matches!(error, ShareError::Manifest { .. }), "{error}");
    }

    #[test]
    fn rejects_invalid_artifact_paths_and_duplicates() {
        for bad_path in [
            "",
            "/etc/passwd",
            "../escape.txt",
            "a/../b.txt",
            "MANIFEST.sha256",
            "dir/trailing/",
            "bad\npath.txt",
        ] {
            let error = ProofArtifact::from_text(bad_path, "text/plain", "ok").unwrap_err();
            assert!(
                matches!(error, ShareError::InvalidOption { name: "path", .. }),
                "{bad_path}: {error}"
            );
        }

        let first = ProofArtifact::from_text("a.txt", "text/plain", "one").unwrap();
        let second = ProofArtifact::from_text("a.txt", "text/plain", "two").unwrap();
        let error =
            ProofBundle::new("b1", "staging", fixed_time(), vec![first, second]).unwrap_err();
        assert!(
            matches!(
                error,
                ShareError::InvalidOption {
                    name: "artifacts",
                    ..
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn bundle_round_trips_through_json() {
        let bundle = sample_bundle();
        let json_text = bundle.to_json_string().unwrap();
        let decoded: ProofBundle = serde_json::from_str(&json_text).unwrap();
        assert_eq!(decoded, bundle);
        verify_bundle(&decoded).unwrap();
    }
}
