//! Pure WFP filter compiler, CIDR range aggregator, and transactional apply planner.
#![forbid(unsafe_code)]

pub mod aggregate;
pub mod compiler;
pub mod transaction;

pub use aggregate::IpRange;
pub use compiler::{
    CompilationStats, CompiledFilter, FilterKey, FilterPlan, FilterSource, PROVIDER_GUID,
    SUBLAYER_GUID, SUBLAYER_WEIGHT, WEIGHT_APP_ALLOW, WEIGHT_DEFAULT_BLOCK, WEIGHT_EXPLICIT_ALLOW,
    WEIGHT_EXPLICIT_BLOCK, WfpLayer, compile,
};
pub use transaction::{
    ApplyReport, FaultInjection, MockWfpBackend, TransactionDiff, TxError, WfpBackend, apply_plan,
    diff,
};
