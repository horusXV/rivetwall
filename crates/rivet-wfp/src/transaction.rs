//! Atomic transactional diffing, application, rollback, and verification for WFP filter plans.
use crate::compiler::{CompiledFilter, FilterKey, FilterPlan};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionDiff {
    pub to_add: Vec<CompiledFilter>,
    pub to_remove: Vec<FilterKey>,
    pub unchanged: usize,
}

impl TransactionDiff {
    pub fn is_empty(&self) -> bool {
        self.to_add.is_empty() && self.to_remove.is_empty()
    }
}

pub fn diff(current: &[CompiledFilter], desired: &FilterPlan) -> TransactionDiff {
    let cur_keys: BTreeSet<FilterKey> = current.iter().map(|f| f.key).collect();
    let des_keys: BTreeSet<FilterKey> = desired.filters.iter().map(|f| f.key).collect();

    let to_add: Vec<CompiledFilter> = desired
        .filters
        .iter()
        .filter(|f| !cur_keys.contains(&f.key))
        .cloned()
        .collect();
    let to_remove: Vec<FilterKey> = current
        .iter()
        .filter(|f| !des_keys.contains(&f.key))
        .map(|f| f.key)
        .collect();
    let unchanged = desired.filters.len() - to_add.len();

    TransactionDiff {
        to_add,
        to_remove,
        unchanged,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub added: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    BeginFailed(String),
    AddFailed { key: FilterKey, detail: String },
    DeleteFailed { key: FilterKey, detail: String },
    CommitFailed(String),
    VerificationMismatch { expected: usize, actual: usize },
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeginFailed(e) => write!(f, "не удалось начать транзакцию WFP: {e}"),
            Self::AddFailed { key, detail } => {
                write!(f, "ошибка добавления фильтра {key}: {detail}")
            }
            Self::DeleteFailed { key, detail } => {
                write!(f, "ошибка удаления фильтра {key}: {detail}")
            }
            Self::CommitFailed(e) => write!(f, "ошибка подтверждения транзакции WFP: {e}"),
            Self::VerificationMismatch { expected, actual } => write!(
                f,
                "расхождение состояния WFP после коммита: ожидалось {expected}, найдено {actual}"
            ),
        }
    }
}

pub trait WfpBackend {
    fn list_filters(&self) -> Result<Vec<CompiledFilter>, String>;
    fn begin(&mut self) -> Result<(), String>;
    fn add_filter(&mut self, filter: &CompiledFilter) -> Result<(), String>;
    fn delete_filter(&mut self, key: FilterKey) -> Result<(), String>;
    fn commit(&mut self) -> Result<(), String>;
    fn abort(&mut self);
}

/// Applies `desired` atomically with add-before-remove ordering and post-commit verification.
pub fn apply_plan(
    backend: &mut impl WfpBackend,
    desired: &FilterPlan,
) -> Result<ApplyReport, TxError> {
    reconcile(backend, desired, false)
}
/// Re-resolve app identities even when stable keys did not change.
pub fn reapply(
    backend: &mut impl WfpBackend,
    desired: &FilterPlan,
) -> Result<ApplyReport, TxError> {
    reconcile(backend, desired, true)
}
fn reconcile(
    backend: &mut impl WfpBackend,
    desired: &FilterPlan,
    force: bool,
) -> Result<ApplyReport, TxError> {
    let current = backend.list_filters().map_err(TxError::BeginFailed)?;
    reconcile_snapshot(backend, desired, force, &current)
}

/// Only upgrade installed app identities whose full descriptor still matches.
/// Other filters and unpublished changes must be left alone.
pub fn upgrade_unicode_ids(
    backend: &mut impl WfpBackend,
    desired: &FilterPlan,
) -> Result<usize, TxError> {
    let current = backend.list_filters().map_err(TxError::BeginFailed)?;
    let mut installed: BTreeMap<_, _> = current.iter().map(|f| (f.key, f.clone())).collect();
    let mut count = 0;
    for filter in &desired.filters {
        if let Some(old) = crate::compiler::previous_app_key(filter)
            && installed.remove(&old).is_some()
        {
            installed.insert(filter.key, filter.clone());
            count += 1;
        }
    }
    if count != 0 {
        let mut target = desired.clone();
        target.filters = installed.into_values().collect();
        reconcile_snapshot(backend, &target, false, &current)?;
    }
    Ok(count)
}

fn reconcile_snapshot(
    backend: &mut impl WfpBackend,
    desired: &FilterPlan,
    force: bool,
    current: &[CompiledFilter],
) -> Result<ApplyReport, TxError> {
    let mut delta = diff(current, desired);
    if force {
        delta.to_add = desired.filters.clone();
        delta.to_remove = current.iter().map(|f| f.key).collect();
        delta.unchanged = 0;
    }
    if delta.is_empty() {
        return Ok(ApplyReport {
            added: 0,
            removed: 0,
            unchanged: delta.unchanged,
            verified: true,
        });
    }

    backend.begin().map_err(TxError::BeginFailed)?;

    if force {
        for &key in &delta.to_remove {
            if let Err(detail) = backend.delete_filter(key) {
                backend.abort();
                return Err(TxError::DeleteFailed { key, detail });
            }
        }
    }
    for filter in &delta.to_add {
        if let Err(detail) = backend.add_filter(filter) {
            backend.abort();
            return Err(TxError::AddFailed {
                key: filter.key,
                detail,
            });
        }
    }

    for &key in delta.to_remove.iter().filter(|_| !force) {
        if let Err(detail) = backend.delete_filter(key) {
            backend.abort();
            return Err(TxError::DeleteFailed { key, detail });
        }
    }

    if let Err(detail) = backend.commit() {
        backend.abort();
        return Err(TxError::CommitFailed(detail));
    }

    let after = backend.list_filters().map_err(TxError::CommitFailed)?;
    let expected_keys: BTreeSet<FilterKey> = desired.filters.iter().map(|f| f.key).collect();
    let actual_keys: BTreeSet<FilterKey> = after.iter().map(|f| f.key).collect();
    if expected_keys != actual_keys {
        return Err(TxError::VerificationMismatch {
            expected: expected_keys.len(),
            actual: actual_keys.len(),
        });
    }

    Ok(ApplyReport {
        added: delta.to_add.len(),
        removed: delta.to_remove.len(),
        unchanged: delta.unchanged,
        verified: true,
    })
}

/// Deterministic in-memory WFP backend with fault injection for unit & integration testing.
#[derive(Debug, Default)]
pub struct MockWfpBackend {
    committed: BTreeMap<FilterKey, CompiledFilter>,
    staged: Option<BTreeMap<FilterKey, CompiledFilter>>,
    pub fault: FaultInjection,
    pub tx_begun: usize,
    pub tx_committed: usize,
    pub tx_aborted: usize,
    add_calls: usize,
    delete_calls: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FaultInjection {
    #[default]
    None,
    FailBegin,
    FailAddAt(usize),
    FailDeleteAt(usize),
    FailCommit,
    CorruptAfterCommit,
}

impl MockWfpBackend {
    pub fn with_fault(fault: FaultInjection) -> Self {
        Self {
            fault,
            ..Default::default()
        }
    }

    pub fn active_count(&self) -> usize {
        self.committed.len()
    }
}

impl WfpBackend for MockWfpBackend {
    fn list_filters(&self) -> Result<Vec<CompiledFilter>, String> {
        Ok(self.committed.values().cloned().collect())
    }

    fn begin(&mut self) -> Result<(), String> {
        if self.fault == FaultInjection::FailBegin {
            return Err("injected begin error".into());
        }
        self.tx_begun += 1;
        self.add_calls = 0;
        self.delete_calls = 0;
        self.staged = Some(self.committed.clone());
        Ok(())
    }

    fn add_filter(&mut self, filter: &CompiledFilter) -> Result<(), String> {
        let idx = self.add_calls;
        self.add_calls += 1;
        if self.fault == FaultInjection::FailAddAt(idx) {
            return Err(format!("injected add error at #{idx}"));
        }
        let staged = self.staged.as_mut().ok_or("no active transaction")?;
        staged.insert(filter.key, filter.clone());
        Ok(())
    }

    fn delete_filter(&mut self, key: FilterKey) -> Result<(), String> {
        let idx = self.delete_calls;
        self.delete_calls += 1;
        if self.fault == FaultInjection::FailDeleteAt(idx) {
            return Err(format!("injected delete error at #{idx}"));
        }
        let staged = self.staged.as_mut().ok_or("no active transaction")?;
        staged.remove(&key);
        Ok(())
    }

    fn commit(&mut self) -> Result<(), String> {
        if self.fault == FaultInjection::FailCommit {
            return Err("injected commit error".into());
        }
        let mut next = self.staged.take().ok_or("no active transaction")?;
        if self.fault == FaultInjection::CorruptAfterCommit {
            next.pop_first();
        }
        self.committed = next;
        self.tx_committed += 1;
        Ok(())
    }

    fn abort(&mut self) {
        if self.staged.take().is_some() {
            self.tx_aborted += 1;
        }
    }
}

#[test]
fn upgrade_only_installed_unicode_ids_and_rollback_on_failure() {
    let mut backend = MockWfpBackend::default();
    let desired = crate::compile(&rivet_policy::Policy {
        allowed_apps: vec![r"C:\Яндекс Музыка.exe".into(), r"C:\draft.exe".into()],
        ..Default::default()
    });
    let mut old = desired.clone();
    old.filters
        .retain(|f| f.app.as_deref() != Some(r"C:\draft.exe"));
    for f in &mut old.filters {
        if let Some(key) = crate::compiler::previous_app_key(f) {
            f.key = key
        }
    }
    apply_plan(&mut backend, &old).unwrap();
    let before = backend.list_filters().unwrap();
    backend.fault = FaultInjection::FailCommit;
    assert!(upgrade_unicode_ids(&mut backend, &desired).is_err());
    assert_eq!(before, backend.list_filters().unwrap());
    backend.fault = FaultInjection::None;
    assert_eq!(upgrade_unicode_ids(&mut backend, &desired).unwrap(), 4);
    assert_eq!(upgrade_unicode_ids(&mut backend, &desired).unwrap(), 0);
    assert_eq!(backend.active_count(), before.len());
    assert!(
        backend
            .list_filters()
            .unwrap()
            .iter()
            .all(|f| desired.filters.contains(f) && f.app.as_deref() != Some(r"C:\draft.exe"))
    );
}
