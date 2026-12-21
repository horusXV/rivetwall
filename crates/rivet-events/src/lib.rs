//! Bounded non-blocking network event pipeline, 2-5s deduplication, and per-app alert batching.
#![forbid(unsafe_code)]

use rivet_policy::{Action, Direction};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

/// Raw event copied out of a WFP callback before returning control to the kernel.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RawNetEvent {
    pub timestamp_ms: u64,
    pub app: Option<String>,
    pub direction: Direction,
    pub protocol: u8,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub local_addr: Option<SocketAddr>,
    pub remote: SocketAddr,
    pub action: Action,
    pub filter_id: u64,
    #[serde(default)]
    pub layer_id: u16,
    pub source_label: Option<String>,
}

/// Bounded queue that drops excess events under packet storms instead of blocking WFP callbacks.
#[derive(Debug)]
pub struct BoundedEventQueue {
    capacity: usize,
    queue: VecDeque<RawNetEvent>,
    dropped: AtomicU64,
}

impl BoundedEventQueue {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "event queue capacity must be > 0");
        Self {
            capacity,
            queue: VecDeque::with_capacity(capacity),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn try_push(&mut self, event: RawNetEvent) -> bool {
        if self.queue.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.queue.push_back(event);
        true
    }

    pub fn drain_all(&mut self) -> Vec<RawNetEvent> {
        self.queue.drain(..).collect()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct DedupKey {
    app: String,
    direction: DirectionKey,
    protocol: u8,
    remote_ip: IpAddr,
    remote_port: u16,
    action: ActionKey,
    filter_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum DirectionKey {
    Out,
    In,
    Both,
}

impl From<Direction> for DirectionKey {
    fn from(d: Direction) -> Self {
        match d {
            Direction::Out => Self::Out,
            Direction::In => Self::In,
            Direction::Both => Self::Both,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ActionKey {
    Block,
    Allow,
}

impl From<Action> for ActionKey {
    fn from(a: Action) -> Self {
        match a {
            Action::Block => Self::Block,
            Action::Allow => Self::Allow,
        }
    }
}

/// Deduplicated event record emitted after the aggregation window.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AggregatedEvent {
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub count: u64,
    pub app: Option<String>,
    pub direction: Direction,
    pub protocol: u8,
    #[serde(default)]
    pub local_addr: Option<SocketAddr>,
    pub remote: SocketAddr,
    pub action: Action,
    pub filter_id: u64,
    #[serde(default)]
    pub layer_id: u16,
    pub source_label: String,
    pub unknown_filter: bool,
}

/// Human-readable WFP ALE layer name for common Windows Filtering Platform layer IDs.
pub fn layer_name(layer_id: u16) -> &'static str {
    match layer_id {
        44 => "ALE_AUTH_RECV_ACCEPT_V4",
        46 => "ALE_AUTH_RECV_ACCEPT_V6",
        48 => "ALE_AUTH_CONNECT_V4",
        50 => "ALE_AUTH_CONNECT_V6",
        52 => "ALE_FLOW_ESTABLISHED_V4",
        54 => "ALE_FLOW_ESTABLISHED_V6",
        36 => "ALE_RESOURCE_ASSIGNMENT_V4",
        38 => "ALE_RESOURCE_ASSIGNMENT_V6",
        40 => "ALE_AUTH_LISTEN_V4",
        42 => "ALE_AUTH_LISTEN_V6",
        _ => "",
    }
}

/// Groups identical events within `window_ms` (typically 2000-5000 ms).
#[derive(Debug)]
pub struct EventAggregator {
    window_ms: u64,
    active: BTreeMap<DedupKey, AggregatedEvent>,
}

impl EventAggregator {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms: window_ms.max(1),
            active: BTreeMap::new(),
        }
    }

    /// Ingests a raw event; returns an expired bucket if a previous window for the same key closed.
    pub fn ingest(&mut self, ev: RawNetEvent) -> Option<AggregatedEvent> {
        let key = DedupKey {
            app: ev
                .app
                .as_deref()
                .map(str::to_ascii_lowercase)
                .unwrap_or_default(),
            direction: ev.direction.into(),
            protocol: ev.protocol,
            remote_ip: ev.remote.ip(),
            remote_port: ev.remote.port(),
            action: ev.action.into(),
            filter_id: ev.filter_id,
        };

        if let Some(existing) = self.active.get_mut(&key) {
            if ev.timestamp_ms.saturating_sub(existing.first_seen_ms) <= self.window_ms {
                existing.count += 1;
                if ev.timestamp_ms > existing.last_seen_ms {
                    existing.last_seen_ms = ev.timestamp_ms;
                }
                return None;
            }
            let finished = self.active.remove(&key);
            self.active.insert(key, make_record(ev));
            return finished;
        }

        self.active.insert(key, make_record(ev));
        None
    }

    /// Flushes all buckets whose window has elapsed relative to `now_ms`.
    pub fn flush_expired(&mut self, now_ms: u64) -> Vec<AggregatedEvent> {
        let expired_keys: Vec<DedupKey> = self
            .active
            .iter()
            .filter(|(_, v)| now_ms.saturating_sub(v.first_seen_ms) >= self.window_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(v) = self.active.remove(&k) {
                out.push(v);
            }
        }
        out
    }

    pub fn flush_all(&mut self) -> Vec<AggregatedEvent> {
        let keys: Vec<DedupKey> = self.active.keys().cloned().collect();
        keys.into_iter()
            .filter_map(|k| self.active.remove(&k))
            .collect()
    }
}

fn make_record(ev: RawNetEvent) -> AggregatedEvent {
    let (source_label, unknown_filter) = match ev.source_label {
        Some(label) if !label.trim().is_empty() => (label, false),
        _ => (format!("Неизвестный фильтр #{}", ev.filter_id), true),
    };
    AggregatedEvent {
        first_seen_ms: ev.timestamp_ms,
        last_seen_ms: ev.timestamp_ms,
        count: 1,
        app: ev.app,
        direction: ev.direction,
        protocol: ev.protocol,
        local_addr: ev.local_addr,
        remote: ev.remote,
        action: ev.action,
        filter_id: ev.filter_id,
        layer_id: ev.layer_id,
        source_label,
        unknown_filter,
    }
}

/// Anti-spam toast summary grouped per application (max `max_endpoints` sample targets shown).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppAlertBatch {
    pub app: String,
    pub total_attempts: u64,
    pub distinct_endpoints: usize,
    pub sample_endpoints: Vec<SocketAddr>,
    pub last_seen_ms: u64,
}

pub fn batch_blocked_alerts(
    events: &[AggregatedEvent],
    max_endpoints: usize,
) -> Vec<AppAlertBatch> {
    let mut by_app: BTreeMap<String, (String, u64, Vec<SocketAddr>, u64)> = BTreeMap::new();
    for ev in events.iter().filter(|e| e.action == Action::Block) {
        let display_app = ev
            .app
            .clone()
            .unwrap_or_else(|| "Неизвестный процесс".into());
        let key = display_app.to_ascii_lowercase();
        let entry = by_app
            .entry(key)
            .or_insert_with(|| (display_app, 0, Vec::new(), ev.last_seen_ms));
        entry.1 += ev.count;
        if !entry.2.contains(&ev.remote) {
            entry.2.push(ev.remote);
        }
        if ev.last_seen_ms > entry.3 {
            entry.3 = ev.last_seen_ms;
        }
    }

    by_app
        .into_values()
        .map(|(app, total_attempts, endpoints, last_seen_ms)| {
            let distinct_endpoints = endpoints.len();
            let sample_endpoints = endpoints.into_iter().take(max_endpoints).collect();
            AppAlertBatch {
                app,
                total_attempts,
                distinct_endpoints,
                sample_endpoints,
                last_seen_ms,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(ts: u64, app: &str, remote: &str, filter_id: u64, source: Option<&str>) -> RawNetEvent {
        RawNetEvent {
            timestamp_ms: ts,
            app: Some(app.into()),
            direction: Direction::Out,
            protocol: 6,
            local_port: 0,
            local_addr: None,
            remote: remote.parse().unwrap(),
            action: Action::Block,
            filter_id,
            layer_id: 48,
            source_label: source.map(str::to_owned),
        }
    }

    #[test]
    fn bounded_queue_counts_drops_without_blocking() {
        let mut q = BoundedEventQueue::new(2);
        assert!(q.try_push(raw(100, r"C:\a.exe", "1.1.1.1:443", 1, Some("r1"))));
        assert!(q.try_push(raw(101, r"C:\a.exe", "1.1.1.2:443", 1, Some("r1"))));
        assert!(!q.try_push(raw(102, r"C:\a.exe", "1.1.1.3:443", 1, Some("r1"))));
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped_total(), 1);
        assert_eq!(q.drain_all().len(), 2);
        assert!(q.is_empty());
    }

    #[test]
    fn dedup_merges_within_window_and_splits_after_window() {
        let mut agg = EventAggregator::new(3_000);
        assert!(
            agg.ingest(raw(
                1_000,
                r"C:\App.exe",
                "203.0.113.10:443",
                7,
                Some("Block")
            ))
            .is_none()
        );
        assert!(
            agg.ingest(raw(
                2_500,
                r"c:\app.exe",
                "203.0.113.10:443",
                7,
                Some("Block")
            ))
            .is_none()
        );
        let closed = agg
            .ingest(raw(
                5_000,
                r"C:\App.exe",
                "203.0.113.10:443",
                7,
                Some("Block"),
            ))
            .expect("first window should close");
        assert_eq!(closed.count, 2);
        assert_eq!(closed.first_seen_ms, 1_000);
        assert_eq!(closed.last_seen_ms, 2_500);
        assert!(!closed.unknown_filter);

        let rest = agg.flush_expired(9_000);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].count, 1);
    }

    #[test]
    fn disappeared_filter_preserves_id_and_marks_unknown() {
        let mut agg = EventAggregator::new(2_000);
        agg.ingest(raw(100, r"C:\App.exe", "8.8.8.8:53", 999, None));
        let out = agg.flush_all();
        assert_eq!(out.len(), 1);
        assert!(out[0].unknown_filter);
        assert_eq!(out[0].filter_id, 999);
        assert!(out[0].source_label.contains("999"));
    }

    #[test]
    fn per_app_alert_batching_collapses_endpoint_storm() {
        let mut agg = EventAggregator::new(2_000);
        for i in 1..=10 {
            agg.ingest(raw(
                100 + i,
                r"C:\Storm.exe",
                &format!("198.51.100.{i}:443"),
                5,
                Some("Default"),
            ));
        }
        let events = agg.flush_all();
        let batches = batch_blocked_alerts(&events, 3);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].total_attempts, 10);
        assert_eq!(batches[0].distinct_endpoints, 10);
        assert_eq!(batches[0].sample_endpoints.len(), 3);
    }
}
