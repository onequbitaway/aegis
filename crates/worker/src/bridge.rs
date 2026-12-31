//! Active worker and MCP bridge action connector.
//!
//! [`WorkerBridgeConnector`] implements [`aegis_contracts::ActionConnector`] for
//! authorized active validation jobs. It validates required scope and budget parameters,
//! obeys [`ActionRequest::dry_run`], and publishes a [`WorkerJobEnvelope`] JSON payload
//! to `aegis.jobs.active.<kind>` on [`aegis_contracts::MessageBus`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use aegis_contracts::action::{
    ActionConnector, ActionKind, ActionOutcome, ActionRequest, ActionStatus,
};
use aegis_contracts::bus::{MessageBus, publish_json};
use aegis_contracts::common::{ActionId, EntityRef, IncidentId};
use aegis_contracts::source::ConnectorInfo;
use aegis_contracts::{Error, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::info;
use uuid::Uuid;

/// The message bus subject prefix for active worker jobs.
pub const ACTIVE_JOB_SUBJECT_PREFIX: &str = "aegis.jobs.active";

/// The schema identifier in [`WorkerJobEnvelope::schema`].
pub const JOB_SCHEMA: &str = "aegis.worker.job.v1";

/// The default connector name reported by [`WorkerBridgeConnector::info`].
pub const DEFAULT_CONNECTOR_NAME: &str = "worker-bridge";

const VENDOR: &str = "aegis";
const PRODUCT: &str = "worker-bridge";

/// Custom action names that [`WorkerBridgeConnector`] supports.
pub mod action_name {
    /// Run an authorized MCP tool invocation.
    pub const MCP_TOOL: &str = "mcp_tool";
    /// Run an authorized Shannon defensive verification job.
    pub const SHANNON_VERIFY: &str = "shannon_verify";
    /// Run an authorized ARTEX adversary emulation job.
    pub const ARTEX_EMULATE: &str = "artex_emulate";
    /// Run an authorized OSINT exposure audit job.
    pub const OSINT_AUDIT: &str = "osint_audit";
}

/// Required parameter keys in [`ActionRequest::parameters`].
pub mod parameter {
    /// The authorized target identifier, host, or URI.
    pub const TARGET: &str = "target";
    /// Maximum job execution time, in seconds. Must be a positive integer.
    pub const TIMEOUT_SECS: &str = "timeout_secs";
    /// Maximum allowed operational noise budget. Must be a positive integer.
    pub const NOISE_BUDGET: &str = "noise_budget";
    /// Cryptographic digest of the signed scope manifest authorizing the job.
    pub const SCOPE_MANIFEST_DIGEST: &str = "scope_manifest_digest";
}

/// The active worker job type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerJobKind {
    /// An authorized MCP tool invocation.
    McpTool,
    /// An authorized Shannon defensive verification job.
    ShannonVerify,
    /// An authorized ARTEX adversary emulation job.
    ArtexEmulate,
    /// An authorized OSINT exposure audit job.
    OsintAudit,
}

impl WorkerJobKind {
    /// Returns all supported job kinds.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::McpTool,
            Self::ShannonVerify,
            Self::ArtexEmulate,
            Self::OsintAudit,
        ]
    }

    /// Returns the snake_case action name for this job kind.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::McpTool => action_name::MCP_TOOL,
            Self::ShannonVerify => action_name::SHANNON_VERIFY,
            Self::ArtexEmulate => action_name::ARTEX_EMULATE,
            Self::OsintAudit => action_name::OSINT_AUDIT,
        }
    }

    /// Returns the [`ActionKind::Custom`] value for this job kind.
    #[must_use]
    pub fn action_kind(&self) -> ActionKind {
        ActionKind::Custom(self.as_str().to_owned())
    }

    /// Returns the concrete bus subject `aegis.jobs.active.<kind>`.
    #[must_use]
    pub fn subject(&self) -> String {
        format!("{ACTIVE_JOB_SUBJECT_PREFIX}.{}", self.as_str())
    }

    /// Maps an [`ActionKind`] to a [`WorkerJobKind`], if supported.
    #[must_use]
    pub fn from_action_kind(kind: &ActionKind) -> Option<Self> {
        let ActionKind::Custom(name) = kind else {
            return None;
        };
        match name.as_str() {
            action_name::MCP_TOOL => Some(Self::McpTool),
            action_name::SHANNON_VERIFY => Some(Self::ShannonVerify),
            action_name::ARTEX_EMULATE => Some(Self::ArtexEmulate),
            action_name::OSINT_AUDIT => Some(Self::OsintAudit),
            _ => None,
        }
    }
}

impl fmt::Display for WorkerJobKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The JSON payload that [`WorkerBridgeConnector`] publishes to the message bus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerJobEnvelope {
    /// The envelope schema version.
    pub schema: String,
    /// The unique correlation identifier for this worker job.
    pub job_id: Uuid,
    /// The identifier of the originating [`ActionRequest`].
    pub action_id: ActionId,
    /// The incident associated with the request, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<IncidentId>,
    /// The active worker job kind.
    pub kind: WorkerJobKind,
    /// The validated authorized target from request parameters.
    pub target: String,
    /// The target entity reference from the action request.
    pub entity: EntityRef,
    /// The validated timeout in seconds.
    pub timeout_secs: u64,
    /// The validated operational noise budget.
    pub noise_budget: u64,
    /// The validated digest of the signed scope manifest.
    pub scope_manifest_digest: String,
    /// The agent or playbook that requested the job.
    pub requested_by: String,
    /// The reason given for the job.
    pub reason: String,
    /// Additional connector parameters forwarded to the worker.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_parameters: BTreeMap<String, Value>,
    /// The time when the connector created the envelope.
    pub created_at: DateTime<Utc>,
}

/// An [`ActionConnector`] that dispatches authorized active worker jobs over [`MessageBus`].
pub struct WorkerBridgeConnector {
    bus: Arc<dyn MessageBus>,
    name: String,
}

impl WorkerBridgeConnector {
    /// Makes a new connector that publishes jobs to `bus`.
    #[must_use]
    pub fn new(bus: Arc<dyn MessageBus>) -> Self {
        Self {
            bus,
            name: DEFAULT_CONNECTOR_NAME.to_owned(),
        }
    }

    /// Sets the connector instance name reported in [`ConnectorInfo`] and [`ActionOutcome`].
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    fn build_envelope(
        &self,
        request: &ActionRequest,
        kind: WorkerJobKind,
    ) -> Result<WorkerJobEnvelope> {
        let target = required_non_empty_string(&request.parameters, parameter::TARGET)?;
        let timeout_secs = required_positive_u64(&request.parameters, parameter::TIMEOUT_SECS)?;
        let noise_budget = required_positive_u64(&request.parameters, parameter::NOISE_BUDGET)?;
        let scope_manifest_digest =
            required_digest(&request.parameters, parameter::SCOPE_MANIFEST_DIGEST)?;

        let mut extra_parameters = BTreeMap::new();
        for (key, value) in &request.parameters {
            if !is_required_parameter(key) {
                extra_parameters.insert(key.clone(), value.clone());
            }
        }

        Ok(WorkerJobEnvelope {
            schema: JOB_SCHEMA.to_owned(),
            job_id: Uuid::now_v7(),
            action_id: request.id,
            incident_id: request.incident_id,
            kind,
            target,
            entity: request.target.clone(),
            timeout_secs,
            noise_budget,
            scope_manifest_digest,
            requested_by: request.requested_by.clone(),
            reason: request.reason.clone(),
            extra_parameters,
            created_at: Utc::now(),
        })
    }
}

#[async_trait]
impl ActionConnector for WorkerBridgeConnector {
    fn info(&self) -> ConnectorInfo {
        ConnectorInfo {
            name: self.name.clone(),
            vendor: VENDOR.to_owned(),
            product: PRODUCT.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    fn supported_actions(&self) -> Vec<ActionKind> {
        WorkerJobKind::all()
            .into_iter()
            .map(|kind| kind.action_kind())
            .collect()
    }

    async fn execute(&self, request: &ActionRequest) -> Result<ActionOutcome> {
        let kind = WorkerJobKind::from_action_kind(&request.kind).ok_or_else(|| {
            Error::Unsupported(format!(
                "connector {} does not support action {:?}",
                self.name, request.kind
            ))
        })?;

        let envelope = self.build_envelope(request, kind)?;
        let subject = kind.subject();
        let details = json!({
            "job_id": envelope.job_id,
            "subject": subject,
            "kind": envelope.kind,
            "target": envelope.target,
            "scope_manifest_digest": envelope.scope_manifest_digest,
            "dry_run": request.dry_run,
            "envelope": envelope,
        });

        if request.dry_run {
            return Ok(ActionOutcome {
                action_id: request.id,
                status: ActionStatus::Simulated,
                connector: self.name.clone(),
                message: format!(
                    "dry run: would publish {} job {} to {} for target {}",
                    kind, envelope.job_id, subject, envelope.target
                ),
                details,
                reversible: false,
                completed_at: Utc::now(),
            });
        }

        publish_json(self.bus.as_ref(), &subject, &envelope).await?;

        info!(
            connector = %self.name,
            action_id = %request.id,
            job_id = %envelope.job_id,
            subject = %subject,
            target = %envelope.target,
            "published active worker job"
        );

        Ok(ActionOutcome {
            action_id: request.id,
            status: ActionStatus::Succeeded,
            connector: self.name.clone(),
            message: format!(
                "published {} job {} to {} for target {}",
                kind, envelope.job_id, subject, envelope.target
            ),
            details,
            reversible: false,
            completed_at: Utc::now(),
        })
    }
}

fn is_required_parameter(key: &str) -> bool {
    matches!(
        key,
        parameter::TARGET
            | parameter::TIMEOUT_SECS
            | parameter::NOISE_BUDGET
            | parameter::SCOPE_MANIFEST_DIGEST
    )
}

fn required_non_empty_string(params: &BTreeMap<String, Value>, key: &str) -> Result<String> {
    let value = params
        .get(key)
        .ok_or_else(|| Error::InvalidInput(format!("missing required parameter `{key}`")))?;
    let text = value
        .as_str()
        .ok_or_else(|| Error::InvalidInput(format!("parameter `{key}` must be a string")))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidInput(format!(
            "parameter `{key}` must not be empty"
        )));
    }
    Ok(trimmed.to_owned())
}

fn required_digest(params: &BTreeMap<String, Value>, key: &str) -> Result<String> {
    let digest = required_non_empty_string(params, key)?;
    if digest.chars().any(char::is_whitespace) {
        return Err(Error::InvalidInput(format!(
            "parameter `{key}` must not contain whitespace"
        )));
    }
    Ok(digest)
}

fn required_positive_u64(params: &BTreeMap<String, Value>, key: &str) -> Result<u64> {
    let value = params
        .get(key)
        .ok_or_else(|| Error::InvalidInput(format!("missing required parameter `{key}`")))?;
    let number = value.as_u64().ok_or_else(|| {
        Error::InvalidInput(format!("parameter `{key}` must be a positive integer"))
    })?;
    if number == 0 {
        return Err(Error::InvalidInput(format!(
            "parameter `{key}` must be greater than zero"
        )));
    }
    Ok(number)
}

#[cfg(test)]
mod tests {
    use aegis_contracts::common::{EntityKind, EntityRef, IncidentId};
    use aegis_testkit::MemoryBus;
    use futures::StreamExt;

    use super::*;

    fn valid_request(kind: ActionKind) -> ActionRequest {
        let mut request = ActionRequest::new(
            kind,
            EntityRef::new(EntityKind::Host, "srv-app-01").with_name("app-01.internal"),
            "purple-orchestrator",
            "authorized quarterly detection validation",
        );
        request.incident_id = Some(IncidentId::new());
        request
            .parameters
            .insert(parameter::TARGET.to_owned(), json!("app-01.internal"));
        request
            .parameters
            .insert(parameter::TIMEOUT_SECS.to_owned(), json!(120));
        request
            .parameters
            .insert(parameter::NOISE_BUDGET.to_owned(), json!(25));
        request.parameters.insert(
            parameter::SCOPE_MANIFEST_DIGEST.to_owned(),
            json!("sha256:0123456789abcdef0123456789abcdef"),
        );
        request
            .parameters
            .insert("tool_name".to_owned(), json!("inventory_check"));
        request
    }

    #[test]
    fn connector_reports_metadata_and_supported_actions() {
        let bus = Arc::new(MemoryBus::default());
        let connector = WorkerBridgeConnector::new(bus).with_name("worker-bridge-prod");

        let info = connector.info();
        assert_eq!(info.name, "worker-bridge-prod");
        assert_eq!(info.vendor, "aegis");
        assert_eq!(info.product, "worker-bridge");

        let actions = connector.supported_actions();
        assert_eq!(
            actions,
            vec![
                ActionKind::Custom("mcp_tool".to_owned()),
                ActionKind::Custom("shannon_verify".to_owned()),
                ActionKind::Custom("artex_emulate".to_owned()),
                ActionKind::Custom("osint_audit".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn dry_run_returns_simulated_without_publishing_to_bus() {
        let bus = Arc::new(MemoryBus::default());
        let connector = WorkerBridgeConnector::new(bus.clone());
        let mut request = valid_request(ActionKind::Custom("artex_emulate".to_owned()));
        request.dry_run = true;

        let outcome = connector.execute(&request).await.unwrap();
        assert_eq!(outcome.action_id, request.id);
        assert_eq!(outcome.status, ActionStatus::Simulated);
        assert_eq!(outcome.connector, DEFAULT_CONNECTOR_NAME);
        assert!(!outcome.reversible);
        assert_eq!(outcome.details["dry_run"], json!(true));
        assert_eq!(
            outcome.details["subject"],
            json!("aegis.jobs.active.artex_emulate")
        );
        assert!(outcome.details["job_id"].as_str().is_some());
        assert!(bus.published().is_empty());
    }

    #[tokio::test]
    async fn live_dispatch_publishes_structured_envelope_for_each_supported_kind() {
        let bus = Arc::new(MemoryBus::default());
        let connector = WorkerBridgeConnector::new(bus.clone());
        let mut stream = bus.subscribe("aegis.jobs.active.*", None).await.unwrap();

        for kind in WorkerJobKind::all() {
            let request = valid_request(kind.action_kind());
            let outcome = connector.execute(&request).await.unwrap();

            assert_eq!(outcome.status, ActionStatus::Succeeded);
            assert_eq!(outcome.action_id, request.id);
            let outcome_job_id = outcome.details["job_id"].as_str().unwrap();

            let message = stream.next().await.unwrap().unwrap();
            assert_eq!(
                message.subject,
                format!("aegis.jobs.active.{}", kind.as_str())
            );

            let envelope: WorkerJobEnvelope = message.decode().unwrap();
            assert_eq!(envelope.schema, JOB_SCHEMA);
            assert_eq!(envelope.job_id.to_string(), outcome_job_id);
            assert_eq!(envelope.action_id, request.id);
            assert_eq!(envelope.incident_id, request.incident_id);
            assert_eq!(envelope.kind, kind);
            assert_eq!(envelope.target, "app-01.internal");
            assert_eq!(envelope.timeout_secs, 120);
            assert_eq!(envelope.noise_budget, 25);
            assert_eq!(
                envelope.scope_manifest_digest,
                "sha256:0123456789abcdef0123456789abcdef"
            );
            assert_eq!(
                envelope.extra_parameters.get("tool_name"),
                Some(&json!("inventory_check"))
            );
        }

        assert_eq!(bus.published().len(), 4);
    }

    #[tokio::test]
    async fn rejects_unsupported_action_kinds() {
        let bus = Arc::new(MemoryBus::default());
        let connector = WorkerBridgeConnector::new(bus.clone());

        let standard = valid_request(ActionKind::BlockIp);
        let error = connector.execute(&standard).await.unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)));

        let unknown_custom = valid_request(ActionKind::Custom("unknown_job".to_owned()));
        let error = connector.execute(&unknown_custom).await.unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)));

        assert!(bus.published().is_empty());
    }

    #[tokio::test]
    async fn validates_all_required_parameters() {
        let bus = Arc::new(MemoryBus::default());
        let connector = WorkerBridgeConnector::new(bus.clone());

        for missing_key in [
            parameter::TARGET,
            parameter::TIMEOUT_SECS,
            parameter::NOISE_BUDGET,
            parameter::SCOPE_MANIFEST_DIGEST,
        ] {
            let mut request = valid_request(ActionKind::Custom("mcp_tool".to_owned()));
            request.parameters.remove(missing_key);
            let error = connector.execute(&request).await.unwrap_err();
            assert!(
                matches!(error, Error::InvalidInput(_)),
                "expected InvalidInput when `{missing_key}` is missing"
            );
        }

        let mut blank_target = valid_request(ActionKind::Custom("shannon_verify".to_owned()));
        blank_target
            .parameters
            .insert(parameter::TARGET.to_owned(), json!("   "));
        assert!(matches!(
            connector.execute(&blank_target).await.unwrap_err(),
            Error::InvalidInput(_)
        ));

        let mut zero_timeout = valid_request(ActionKind::Custom("osint_audit".to_owned()));
        zero_timeout
            .parameters
            .insert(parameter::TIMEOUT_SECS.to_owned(), json!(0));
        assert!(matches!(
            connector.execute(&zero_timeout).await.unwrap_err(),
            Error::InvalidInput(_)
        ));

        let mut zero_budget = valid_request(ActionKind::Custom("osint_audit".to_owned()));
        zero_budget
            .parameters
            .insert(parameter::NOISE_BUDGET.to_owned(), json!(0));
        assert!(matches!(
            connector.execute(&zero_budget).await.unwrap_err(),
            Error::InvalidInput(_)
        ));

        let mut bad_digest = valid_request(ActionKind::Custom("mcp_tool".to_owned()));
        bad_digest.parameters.insert(
            parameter::SCOPE_MANIFEST_DIGEST.to_owned(),
            json!("sha256:bad digest"),
        );
        assert!(matches!(
            connector.execute(&bad_digest).await.unwrap_err(),
            Error::InvalidInput(_)
        ));

        // Dry run must also reject invalid parameters.
        let mut invalid_dry_run = valid_request(ActionKind::Custom("mcp_tool".to_owned()));
        invalid_dry_run.dry_run = true;
        invalid_dry_run.parameters.remove(parameter::TARGET);
        assert!(matches!(
            connector.execute(&invalid_dry_run).await.unwrap_err(),
            Error::InvalidInput(_)
        ));

        assert!(bus.published().is_empty());
    }
}
