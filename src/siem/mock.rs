//! In-memory mock telemetry backend for tests (MOON-358).
//!
//! Supports scripting all three result states (`Completed` with rows or genuinely empty,
//! `CouldNotRun`, and `Failed`) and records every query that actually reached the backend so tests
//! can prove policy-refused queries never cross the seam.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use super::{
    AlertRecord, BackendCapabilities, DeployedRule, ExportedRule, LogSource, NativeQuery,
    QueryPage, QueryWindow, RuleExportRequest, TelemetryBackend, TelemetryError,
};

/// One query invocation recorded by [`MockBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedQuery {
    pub native: NativeQuery,
    pub window: QueryWindow,
    pub limit: u32,
}

/// Configurable in-memory [`TelemetryBackend`] for offline tests.
pub struct MockBackend {
    capabilities: BackendCapabilities,
    sources: Vec<LogSource>,
    latencies: BTreeMap<String, Duration>,
    queue: Mutex<VecDeque<Result<QueryPage, TelemetryError>>>,
    default_response: Result<QueryPage, TelemetryError>,
    export_response: Option<Result<ExportedRule, TelemetryError>>,
    alerts_response: Option<Result<Vec<AlertRecord>, TelemetryError>>,
    rules_response: Option<Result<Vec<DeployedRule>, TelemetryError>>,
    recorded: Mutex<Vec<RecordedQuery>>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockBackend {
    /// Construct a mock backend that supports queries and structured filters, does not support rule
    /// export, and returns an empty completed page by default.
    pub fn new() -> Self {
        Self {
            capabilities: BackendCapabilities {
                query: true,
                structured_filters: true,
                export_rule: false,
                alert_query: false,
                rule_list: false,
            },
            sources: Vec::new(),
            latencies: BTreeMap::new(),
            queue: Mutex::new(VecDeque::new()),
            default_response: Ok(QueryPage {
                rows: Vec::new(),
                truncated: false,
                bytes_scanned: 0,
            }),
            export_response: None,
            alerts_response: None,
            rules_response: None,
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub fn with_capabilities(mut self, capabilities: BackendCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn with_source(mut self, source: LogSource) -> Self {
        self.latencies.insert(
            source.name.clone(),
            Duration::from_secs(source.latency_secs),
        );
        self.sources.push(source);
        self
    }

    /// Push a scripted response to be returned by the next `query()` call (FIFO).
    pub fn push_response(self, response: Result<QueryPage, TelemetryError>) -> Self {
        self.queue
            .lock()
            .expect("mock backend queue")
            .push_back(response);
        self
    }

    /// Set the fallback response returned once the scripted FIFO queue is empty.
    pub fn with_default_response(mut self, response: Result<QueryPage, TelemetryError>) -> Self {
        self.default_response = response;
        self
    }

    pub fn with_export_response(mut self, response: Result<ExportedRule, TelemetryError>) -> Self {
        self.export_response = Some(response);
        self
    }

    pub fn with_alerts_response(
        mut self,
        response: Result<Vec<AlertRecord>, TelemetryError>,
    ) -> Self {
        self.alerts_response = Some(response);
        self
    }

    pub fn with_rules_response(
        mut self,
        response: Result<Vec<DeployedRule>, TelemetryError>,
    ) -> Self {
        self.rules_response = Some(response);
        self
    }

    /// Every query that reached this mock backend, in call order.
    pub fn recorded_queries(&self) -> Vec<RecordedQuery> {
        self.recorded.lock().expect("mock backend recorded").clone()
    }
}

#[async_trait::async_trait]
impl TelemetryBackend for MockBackend {
    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities
    }

    async fn sources(&self) -> Result<Vec<LogSource>, TelemetryError> {
        Ok(self.sources.clone())
    }

    async fn query(
        &self,
        native: &NativeQuery,
        window: &QueryWindow,
        limit: u32,
    ) -> Result<QueryPage, TelemetryError> {
        self.capabilities.require("query")?;
        let _ = window.duration_secs()?;
        self.recorded
            .lock()
            .expect("mock backend recorded")
            .push(RecordedQuery {
                native: native.clone(),
                window: window.clone(),
                limit,
            });
        let next = self.queue.lock().expect("mock backend queue").pop_front();
        next.unwrap_or_else(|| self.default_response.clone())
    }

    async fn latency(&self, source: &str) -> Result<Duration, TelemetryError> {
        self.latencies
            .get(source)
            .copied()
            .ok_or_else(|| TelemetryError::failed(format!("unknown log source '{source}'")))
    }

    async fn export(&self, rule: &RuleExportRequest) -> Result<ExportedRule, TelemetryError> {
        self.capabilities.require("export_rule")?;
        match &self.export_response {
            Some(res) => res.clone(),
            None => Ok(ExportedRule {
                format: "mock".into(),
                content: format!("rule {}: {}", rule.id, rule.title),
            }),
        }
    }

    async fn list_alerts(
        &self,
        _window: Option<&QueryWindow>,
        limit: u32,
    ) -> Result<Vec<AlertRecord>, TelemetryError> {
        self.capabilities.require("alert_query")?;
        match &self.alerts_response {
            Some(Ok(alerts)) => Ok(alerts.iter().take(limit as usize).cloned().collect()),
            Some(Err(e)) => Err(e.clone()),
            None => Ok(Vec::new()),
        }
    }

    async fn list_rules(&self) -> Result<Vec<DeployedRule>, TelemetryError> {
        self.capabilities.require("rule_list")?;
        match &self.rules_response {
            Some(res) => res.clone(),
            None => Ok(Vec::new()),
        }
    }
}
