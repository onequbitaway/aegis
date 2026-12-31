//! Active worker orchestration bridge and purple-team detection-gap analyzer.
//!
//! This crate provides two defensive components that talk to other AEGIS subsystems only
//! through [`aegis_contracts`]:
//!
//! - [`bridge::WorkerBridgeConnector`] implements [`aegis_contracts::ActionConnector`] to
//!   validate authorized-scope parameters and publish structured job envelopes onto
//!   [`aegis_contracts::MessageBus`].
//! - [`purple::PurpleDiffAnalyzer`] queries [`aegis_contracts::DefensiveGraph`] for an
//!   authorized emulation run and compares `explored_path` steps against `detected_by`
//!   alerts and decoy hits to produce a [`purple::DetectionGapReport`].

pub mod bridge;
pub mod purple;

pub use bridge::{
    ACTIVE_JOB_SUBJECT_PREFIX, DEFAULT_CONNECTOR_NAME, JOB_SCHEMA, WorkerBridgeConnector,
    WorkerJobEnvelope, WorkerJobKind, action_name, parameter,
};
pub use purple::{
    DetectionGapReport, EmulatedStep, GapRecommendation, PurpleDiffAnalyzer, RecommendationKind,
    RecommendationPriority, StepStatus,
};
