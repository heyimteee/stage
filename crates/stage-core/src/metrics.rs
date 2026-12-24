#![allow(clippy::result_large_err)]
//! Local-only low-cardinality metrics snapshot types and aggregation.
//!
//! Labels are restricted to closed enumerations (`kind`, `mode`, `result`, `error_class`)
//! and never contain run/test IDs, stage names or host paths. Collection never leaves the host.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const METRICS_SCHEMA_VERSION: u32 = 1;
pub const DURATION_BUCKETS_MS: [u64; 8] = [10, 50, 100, 500, 1000, 5000, 30_000, 300_000];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Histogram {
    pub buckets: Vec<u64>,
    pub count: u64,
    pub sum: u64,
}

impl Histogram {
    pub fn from_bounds(bounds: &[u64]) -> Self {
        Self {
            buckets: vec![0; bounds.len() + 1],
            count: 0,
            sum: 0,
        }
    }

    pub fn observe(&mut self, value: u64, bounds: &[u64]) {
        let mut index = bounds.len();
        for (i, bound) in bounds.iter().enumerate() {
            if value <= *bound {
                index = i;
                break;
            }
        }
        if self.buckets.len() != bounds.len() + 1 {
            self.buckets = vec![0; bounds.len() + 1];
        }
        self.buckets[index] = self.buckets[index].saturating_add(1);
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(value);
    }

    pub fn to_value(&self, bounds: &[u64]) -> Value {
        let mut buckets = Vec::new();
        for (index, bound) in bounds.iter().enumerate() {
            let count = self.buckets.iter().take(index + 1).sum::<u64>();
            buckets.push(json!({"le": bound, "count": count}));
        }
        buckets.push(json!({"le": "Infinity", "count": self.count}));
        json!({
            "buckets": buckets,
            "count": self.count,
            "sum": self.sum,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MetricsState {
    pub restart_count: u64,
    pub runs_total: u64,
    pub runs_by_result: BTreeMap<String, u64>,
    pub tests_by_result: BTreeMap<String, u64>,
    pub run_durations: BTreeMap<String, Histogram>,
    pub capture_failures_total: u64,
    pub cleanup_failures_total: u64,
    pub prune_total: u64,
    pub export_total: u64,
    pub import_total: u64,
}

impl MetricsState {
    pub fn record_run(
        &mut self,
        mode: &str,
        result: &str,
        duration_ms: u64,
        test_results: &[(&str, &str)],
    ) {
        self.runs_total = self.runs_total.saturating_add(1);
        let key = format!("{}:{}", normalize_label(mode), normalize_label(result));
        *self.runs_by_result.entry(key).or_insert(0) += 1;
        let histogram = self
            .run_durations
            .entry(normalize_label(mode))
            .or_insert_with(|| Histogram::from_bounds(&DURATION_BUCKETS_MS));
        histogram.observe(duration_ms, &DURATION_BUCKETS_MS);
        for (_, status) in test_results {
            *self
                .tests_by_result
                .entry(normalize_label(status))
                .or_insert(0) += 1;
        }
    }

    pub fn record_capture_failure(&mut self) {
        self.capture_failures_total = self.capture_failures_total.saturating_add(1);
    }

    pub fn record_cleanup_failure(&mut self) {
        self.cleanup_failures_total = self.cleanup_failures_total.saturating_add(1);
    }

    pub fn record_prune(&mut self, entries: u64) {
        self.prune_total = self.prune_total.saturating_add(entries);
    }

    pub fn record_export(&mut self) {
        self.export_total = self.export_total.saturating_add(1);
    }

    pub fn record_import(&mut self) {
        self.import_total = self.import_total.saturating_add(1);
    }

    pub fn to_snapshot(&self, gauges: &MetricsGauges) -> Value {
        let mut counters = Vec::new();
        counters.push(json!({
            "name": "stage.runs.total",
            "labels": {},
            "value": self.runs_total,
        }));
        for (key, value) in &self.runs_by_result {
            let (mode, result) = key.split_once(':').unwrap_or(("unknown", key));
            counters.push(json!({
                "name": "stage.runs.by_result",
                "labels": {"mode": mode, "result": result},
                "value": value,
            }));
        }
        for (result, value) in &self.tests_by_result {
            counters.push(json!({
                "name": "stage.tests.by_result",
                "labels": {"result": result},
                "value": value,
            }));
        }
        counters.push(json!({
            "name": "stage.capture.failures.total",
            "labels": {},
            "value": self.capture_failures_total,
        }));
        counters.push(json!({
            "name": "stage.cleanup.failures.total",
            "labels": {},
            "value": self.cleanup_failures_total,
        }));
        counters.push(json!({
            "name": "stage.evidence.pruned.total",
            "labels": {},
            "value": self.prune_total,
        }));
        counters.push(json!({
            "name": "stage.evidence.exported.total",
            "labels": {},
            "value": self.export_total,
        }));
        counters.push(json!({
            "name": "stage.evidence.imported.total",
            "labels": {},
            "value": self.import_total,
        }));
        counters.push(json!({
            "name": "stage.daemon.reconnects.total",
            "labels": {},
            "value": gauges.reconnects_total,
        }));
        counters.push(json!({
            "name": "stage.daemon.connections.total",
            "labels": {},
            "value": gauges.connections_total,
        }));
        counters.push(json!({
            "name": "stage.events.append_errors.total",
            "labels": {"error_class": "environment_failure"},
            "value": gauges.event_append_errors_total,
        }));
        let mut histograms = Vec::new();
        for (mode, histogram) in &self.run_durations {
            let mut item = histogram.to_value(&DURATION_BUCKETS_MS);
            if let Some(object) = item.as_object_mut() {
                object.insert(String::from("name"), json!("stage.run.duration_ms"));
                object.insert(String::from("labels"), json!({"mode": mode}));
            }
            histograms.push(item);
        }
        json!({
            "schema_version": METRICS_SCHEMA_VERSION,
            "kind": "metrics",
            "local_only": true,
            "collector": "local",
            "labels_policy": "low-cardinality: kind, mode, result, error_class only",
            "restart_count": self.restart_count,
            "counters": counters,
            "histograms": histograms,
            "gauges": gauges.to_values(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct MetricsGauges {
    pub active_runs: u64,
    pub last_event_seq: u64,
    pub evidence_runs: u64,
    pub evidence_bytes: u64,
    pub disk_free_bytes: Option<u64>,
    pub connections_total: u64,
    pub connections_active: u64,
    pub subscriptions_active: u64,
    pub reconnects_total: u64,
    pub event_append_errors_total: u64,
}

impl MetricsGauges {
    pub fn to_values(&self) -> Value {
        let mut values = vec![
            json!({"name": "stage.runs.active", "labels": {}, "value": self.active_runs}),
            json!({"name": "stage.events.last_seq", "labels": {}, "value": self.last_event_seq}),
            json!({"name": "stage.evidence.runs", "labels": {}, "value": self.evidence_runs}),
            json!({"name": "stage.evidence.bytes", "labels": {}, "value": self.evidence_bytes}),
            json!({"name": "stage.daemon.connections.active", "labels": {}, "value": self.connections_active}),
            json!({"name": "stage.daemon.subscriptions.active", "labels": {}, "value": self.subscriptions_active}),
        ];
        if let Some(free) = self.disk_free_bytes {
            values.push(json!({"name": "stage.disk.free_bytes", "labels": {}, "value": free}));
        }
        Value::Array(values)
    }
}

fn normalize_label(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || *ch == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        String::from("unknown")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_snapshot_uses_low_cardinality_labels_only() {
        let mut state = MetricsState {
            restart_count: 2,
            ..MetricsState::default()
        };
        state.record_run("twin", "pass", 42, &[("smoke", "pass")]);
        state.record_run("twin", "fail", 700, &[("smoke", "fail")]);
        let snapshot = state.to_snapshot(&MetricsGauges {
            active_runs: 1,
            last_event_seq: 12,
            evidence_runs: 2,
            evidence_bytes: 4096,
            disk_free_bytes: None,
            connections_total: 5,
            connections_active: 1,
            subscriptions_active: 0,
            reconnects_total: 1,
            event_append_errors_total: 0,
        });
        assert_eq!(snapshot["schema_version"], 1);
        assert_eq!(snapshot["local_only"], true);
        let text = serde_json::to_string(&snapshot).unwrap();
        for forbidden in ["run-2026", "smoke", "/Users/", "/home/"] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
        assert!(snapshot["histograms"].as_array().unwrap()[0]["buckets"].is_array());
    }
}
