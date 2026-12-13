//! Pure field-mapping profiles, portable detection rules, deterministic replay verification,
//! coverage assessment, and Sigma YAML rendering for Purple M2.
//!
//! Everything here is pure data and deterministic evaluation with zero async runtime and zero
//! product-specific dependencies (Constitution Principle V). Backends such as Loki implement
//! backend-native export (`export_rule`) from [`DetectionRule`] while `bee-core` owns canonical
//! field normalization, rule replay semantics, and portable Sigma rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::siem::{
    ExportedRule, FilterOp, JoinKind, Observation, QueryFilter, QueryRow, QueryWindow,
    RuleExportRequest, TelemetryError,
};

/// Bounded regex size limit for deterministic replay and validation (ReDoS/OOM guard).
pub const MAX_FILTER_REGEX_BYTES: usize = 256 * 1024;

// ---------------------------------------------------------------------------
// Portable field-mapping profiles
// ---------------------------------------------------------------------------

/// One canonical-to-source field mapping entry.
///
/// `source_paths[0]` is the primary source path used when translating a canonical [`QueryFilter`]
/// into a backend query; every entry in `source_paths` is consulted in priority order when
/// normalizing a [`QueryRow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldMappingEntry {
    pub canonical: &'static str,
    pub source_paths: &'static [&'static str],
}

/// Named field-mapping profile normalizing raw source schemas to canonical field names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldMappingProfile {
    pub name: &'static str,
    pub description: &'static str,
    pub entries: &'static [FieldMappingEntry],
}

const TETRAGON_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "process.executable",
        source_paths: &[
            "process_exec.process.binary",
            "process_exit.process.binary",
            "process_kprobe.process.binary",
            "process.binary",
        ],
    },
    FieldMappingEntry {
        canonical: "process.args",
        source_paths: &[
            "process_exec.process.arguments",
            "process_exit.process.arguments",
            "process_kprobe.process.arguments",
            "process.arguments",
        ],
    },
    FieldMappingEntry {
        canonical: "process.pid",
        source_paths: &[
            "process_exec.process.pid",
            "process_exit.process.pid",
            "process_kprobe.process.pid",
            "process.pid",
        ],
    },
    FieldMappingEntry {
        canonical: "process.cwd",
        source_paths: &[
            "process_exec.process.cwd",
            "process_exit.process.cwd",
            "process.cwd",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.executable",
        source_paths: &[
            "process_exec.parent.binary",
            "process_exit.parent.binary",
            "parent.binary",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.args",
        source_paths: &[
            "process_exec.parent.arguments",
            "process_exit.parent.arguments",
            "parent.arguments",
        ],
    },
    FieldMappingEntry {
        canonical: "user.id",
        source_paths: &[
            "process_exec.process.uid",
            "process_exit.process.uid",
            "process.uid",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.pod.name",
        source_paths: &[
            "process_exec.process.pod.name",
            "process_exit.process.pod.name",
            "process_kprobe.process.pod.name",
            "k8s.pod_name",
            "process.pod.name",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.namespace",
        source_paths: &[
            "process_exec.process.pod.namespace",
            "process_exit.process.pod.namespace",
            "process_kprobe.process.pod.namespace",
            "k8s.namespace",
            "process.pod.namespace",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.container.name",
        source_paths: &[
            "process_exec.process.pod.container.name",
            "process_exit.process.pod.container.name",
            "process_kprobe.process.pod.container.name",
            "k8s.container_name",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.container.image",
        source_paths: &[
            "process_exec.process.pod.container.image.name",
            "process_exit.process.pod.container.image.name",
        ],
    },
    FieldMappingEntry {
        canonical: "host.name",
        source_paths: &["node_name", "host.name"],
    },
];

const TRAWL_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "host.name",
        source_paths: &["target.node", "host.name"],
    },
    FieldMappingEntry {
        canonical: "network.interface",
        source_paths: &["target.interface", "network.interface"],
    },
    FieldMappingEntry {
        canonical: "event.provider",
        source_paths: &["source.kind", "event.provider"],
    },
    FieldMappingEntry {
        canonical: "event.kind",
        source_paths: &["observation_type", "event.kind"],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &["src_ip", "source.ip", "connection.src_ip"],
    },
    FieldMappingEntry {
        canonical: "destination.ip",
        source_paths: &["dst_ip", "destination.ip", "connection.dst_ip"],
    },
    FieldMappingEntry {
        canonical: "destination.port",
        source_paths: &["dst_port", "destination.port", "connection.dst_port"],
    },
    FieldMappingEntry {
        canonical: "network.protocol",
        source_paths: &["protocol", "network.protocol", "connection.protocol"],
    },
];

const K8S_AUDIT_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "k8s.audit.verb",
        source_paths: &["verb"],
    },
    FieldMappingEntry {
        canonical: "k8s.resource",
        source_paths: &["objectRef.resource"],
    },
    FieldMappingEntry {
        canonical: "k8s.subresource",
        source_paths: &["objectRef.subresource"],
    },
    FieldMappingEntry {
        canonical: "k8s.namespace",
        source_paths: &["objectRef.namespace"],
    },
    FieldMappingEntry {
        canonical: "k8s.object.name",
        source_paths: &["objectRef.name"],
    },
    FieldMappingEntry {
        canonical: "user.name",
        source_paths: &["user.username"],
    },
    FieldMappingEntry {
        canonical: "http.response.status_code",
        source_paths: &["responseStatus.code"],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &["sourceIPs.0", "sourceIPs"],
    },
];

const ECS_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "process.executable",
        source_paths: &["process.executable", "process.exe"],
    },
    FieldMappingEntry {
        canonical: "process.args",
        source_paths: &["process.command_line", "process.args"],
    },
    FieldMappingEntry {
        canonical: "process.command_line",
        source_paths: &["process.command_line", "process.args"],
    },
    FieldMappingEntry {
        canonical: "process.name",
        source_paths: &["process.name"],
    },
    FieldMappingEntry {
        canonical: "process.pid",
        source_paths: &["process.pid"],
    },
    FieldMappingEntry {
        canonical: "process.parent.executable",
        source_paths: &["process.parent.executable", "process.parent.name"],
    },
    FieldMappingEntry {
        canonical: "user.name",
        source_paths: &["user.name", "user.effective.name"],
    },
    FieldMappingEntry {
        canonical: "user.id",
        source_paths: &["user.id", "user.effective.id"],
    },
    FieldMappingEntry {
        canonical: "host.name",
        source_paths: &["host.name", "host.hostname"],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &["source.ip", "client.ip"],
    },
    FieldMappingEntry {
        canonical: "source.port",
        source_paths: &["source.port", "client.port"],
    },
    FieldMappingEntry {
        canonical: "destination.ip",
        source_paths: &["destination.ip", "server.ip"],
    },
    FieldMappingEntry {
        canonical: "destination.port",
        source_paths: &["destination.port", "server.port"],
    },
    FieldMappingEntry {
        canonical: "network.protocol",
        source_paths: &["network.protocol", "network.transport"],
    },
    FieldMappingEntry {
        canonical: "event.action",
        source_paths: &["event.action"],
    },
    FieldMappingEntry {
        canonical: "event.category",
        source_paths: &["event.category"],
    },
    FieldMappingEntry {
        canonical: "event.outcome",
        source_paths: &["event.outcome"],
    },
    FieldMappingEntry {
        canonical: "event.provider",
        source_paths: &["event.provider", "event.module"],
    },
    FieldMappingEntry {
        canonical: "k8s.pod.name",
        source_paths: &["kubernetes.pod.name", "k8s.pod.name"],
    },
    FieldMappingEntry {
        canonical: "k8s.namespace",
        source_paths: &["kubernetes.namespace", "k8s.namespace"],
    },
    FieldMappingEntry {
        canonical: "k8s.container.name",
        source_paths: &["kubernetes.container.name", "k8s.container.name"],
    },
    FieldMappingEntry {
        canonical: "http.request.method",
        source_paths: &["http.request.method"],
    },
    FieldMappingEntry {
        canonical: "http.response.status_code",
        source_paths: &["http.response.status_code"],
    },
    FieldMappingEntry {
        canonical: "url.path",
        source_paths: &["url.path", "url.original"],
    },
    FieldMappingEntry {
        canonical: "file.path",
        source_paths: &["file.path"],
    },
    FieldMappingEntry {
        canonical: "cloud.account.id",
        source_paths: &["cloud.account.id"],
    },
    FieldMappingEntry {
        canonical: "cloud.region",
        source_paths: &["cloud.region"],
    },
    FieldMappingEntry {
        canonical: "cloud.provider",
        source_paths: &["cloud.provider"],
    },
];

const CLOUDTRAIL_V1_ENTRIES: &[FieldMappingEntry] = &[
    // Raw CloudTrail records carry the event time in `eventTime`, not `@timestamp`.
    FieldMappingEntry {
        canonical: "@timestamp",
        source_paths: &["@timestamp", "eventTime"],
    },
    FieldMappingEntry {
        canonical: "event.action",
        source_paths: &["eventName", "aws.cloudtrail.event_name"],
    },
    FieldMappingEntry {
        canonical: "event.provider",
        source_paths: &["eventSource", "aws.cloudtrail.event_source"],
    },
    FieldMappingEntry {
        canonical: "event.kind",
        source_paths: &["eventType", "aws.cloudtrail.event_type"],
    },
    FieldMappingEntry {
        canonical: "event.id",
        source_paths: &["eventID", "event.id"],
    },
    FieldMappingEntry {
        canonical: "user.name",
        source_paths: &[
            "userIdentity.userName",
            "userIdentity.sessionContext.sessionIssuer.userName",
            "userIdentity.arn",
            "userIdentity.principalId",
        ],
    },
    FieldMappingEntry {
        canonical: "user.id",
        source_paths: &["userIdentity.principalId", "userIdentity.accountId"],
    },
    FieldMappingEntry {
        canonical: "user.type",
        source_paths: &["userIdentity.type"],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &["sourceIPAddress", "source.ip"],
    },
    FieldMappingEntry {
        canonical: "user_agent.original",
        source_paths: &["userAgent", "user_agent.original"],
    },
    FieldMappingEntry {
        canonical: "cloud.region",
        source_paths: &["awsRegion", "cloud.region"],
    },
    FieldMappingEntry {
        canonical: "cloud.account.id",
        source_paths: &[
            "recipientAccountId",
            "userIdentity.accountId",
            "cloud.account.id",
        ],
    },
    FieldMappingEntry {
        canonical: "error.code",
        source_paths: &["errorCode", "aws.cloudtrail.error_code"],
    },
    FieldMappingEntry {
        canonical: "error.message",
        source_paths: &["errorMessage", "aws.cloudtrail.error_message"],
    },
];

const SYSMON_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "event.code",
        source_paths: &["winlog.event_id", "EventID", "event.code"],
    },
    FieldMappingEntry {
        canonical: "process.executable",
        source_paths: &[
            "winlog.event_data.Image",
            "EventData.Image",
            "Image",
            "process.executable",
        ],
    },
    FieldMappingEntry {
        canonical: "process.args",
        source_paths: &[
            "winlog.event_data.CommandLine",
            "EventData.CommandLine",
            "CommandLine",
            "process.command_line",
        ],
    },
    FieldMappingEntry {
        canonical: "process.command_line",
        source_paths: &[
            "winlog.event_data.CommandLine",
            "EventData.CommandLine",
            "CommandLine",
            "process.command_line",
        ],
    },
    FieldMappingEntry {
        canonical: "process.pid",
        source_paths: &[
            "winlog.event_data.ProcessId",
            "EventData.ProcessId",
            "ProcessId",
            "process.pid",
        ],
    },
    FieldMappingEntry {
        canonical: "process.cwd",
        source_paths: &[
            "winlog.event_data.CurrentDirectory",
            "EventData.CurrentDirectory",
            "CurrentDirectory",
            "process.working_directory",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.executable",
        source_paths: &[
            "winlog.event_data.ParentImage",
            "EventData.ParentImage",
            "ParentImage",
            "process.parent.executable",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.args",
        source_paths: &[
            "winlog.event_data.ParentCommandLine",
            "EventData.ParentCommandLine",
            "ParentCommandLine",
            "process.parent.command_line",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.pid",
        source_paths: &[
            "winlog.event_data.ParentProcessId",
            "EventData.ParentProcessId",
            "ParentProcessId",
            "process.parent.pid",
        ],
    },
    FieldMappingEntry {
        canonical: "user.name",
        source_paths: &[
            "winlog.event_data.User",
            "EventData.User",
            "User",
            "user.name",
        ],
    },
    FieldMappingEntry {
        canonical: "host.name",
        source_paths: &["winlog.computer_name", "Computer", "host.name"],
    },
    FieldMappingEntry {
        canonical: "file.path",
        source_paths: &[
            "winlog.event_data.TargetFilename",
            "EventData.TargetFilename",
            "TargetFilename",
            "file.path",
        ],
    },
    FieldMappingEntry {
        canonical: "registry.path",
        source_paths: &[
            "winlog.event_data.TargetObject",
            "EventData.TargetObject",
            "TargetObject",
            "registry.path",
        ],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &[
            "winlog.event_data.SourceIp",
            "EventData.SourceIp",
            "SourceIp",
            "source.ip",
        ],
    },
    FieldMappingEntry {
        canonical: "source.port",
        source_paths: &[
            "winlog.event_data.SourcePort",
            "EventData.SourcePort",
            "SourcePort",
            "source.port",
        ],
    },
    FieldMappingEntry {
        canonical: "destination.ip",
        source_paths: &[
            "winlog.event_data.DestinationIp",
            "EventData.DestinationIp",
            "DestinationIp",
            "destination.ip",
        ],
    },
    FieldMappingEntry {
        canonical: "destination.port",
        source_paths: &[
            "winlog.event_data.DestinationPort",
            "EventData.DestinationPort",
            "DestinationPort",
            "destination.port",
        ],
    },
    FieldMappingEntry {
        canonical: "dns.question.name",
        source_paths: &[
            "winlog.event_data.QueryName",
            "EventData.QueryName",
            "QueryName",
            "dns.question.name",
        ],
    },
];

const IDENTITY_ENTRIES: &[FieldMappingEntry] = &[];

pub const TETRAGON_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "tetragon-v1",
    description: "Tetragon JSON export-stdout process/k8s events to canonical ECS-style fields",
    entries: TETRAGON_V1_ENTRIES,
};

pub const TRAWL_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "trawl-v1",
    description: "Trawl/Zeek network connection observations to canonical network fields",
    entries: TRAWL_V1_ENTRIES,
};

pub const K8S_AUDIT_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "k8s-audit-v1",
    description: "Kubernetes API Server audit events to canonical k8s/user fields",
    entries: K8S_AUDIT_V1_ENTRIES,
};

pub const ECS_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "ecs-v1",
    description: "Elastic Common Schema (ECS) telemetry events to canonical fields",
    entries: ECS_V1_ENTRIES,
};

pub const CLOUDTRAIL_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "cloudtrail-v1",
    description: "AWS CloudTrail JSON audit events to canonical cloud/user/event fields",
    entries: CLOUDTRAIL_V1_ENTRIES,
};

pub const SYSMON_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "sysmon-v1",
    description: "Windows Sysmon / Winlogbeat events to canonical process/file/network fields",
    entries: SYSMON_V1_ENTRIES,
};

pub const IDENTITY_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "identity",
    description: "Pass-through profile for already-canonical telemetry sources",
    entries: IDENTITY_ENTRIES,
};

/// Look up a built-in field-mapping profile by name (`field_mapping_ref`).
pub fn builtin_field_mapping(name: &str) -> Option<&'static FieldMappingProfile> {
    match name.trim() {
        "tetragon-v1" | "tetragon-process-v1" => Some(&TETRAGON_V1_PROFILE),
        "trawl-v1" | "trawl-zeek-connection-v1" => Some(&TRAWL_V1_PROFILE),
        "k8s-audit-v1" => Some(&K8S_AUDIT_V1_PROFILE),
        "ecs-v1" | "ecs" => Some(&ECS_V1_PROFILE),
        "cloudtrail-v1" | "cloudtrail" => Some(&CLOUDTRAIL_V1_PROFILE),
        "sysmon-v1" | "sysmon" => Some(&SYSMON_V1_PROFILE),
        "identity" => Some(&IDENTITY_PROFILE),
        _ => None,
    }
}

/// All built-in field-mapping profile names.
pub const BUILTIN_FIELD_MAPPINGS: &[&str] = &[
    "tetragon-v1",
    "trawl-v1",
    "k8s-audit-v1",
    "ecs-v1",
    "cloudtrail-v1",
    "sysmon-v1",
    "identity",
];

/// Owned field-mapping profile supporting both built-in profiles and operator-configured custom
/// profiles (`[siem.field_mappings.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldMappingSpec {
    pub name: String,
    pub entries: BTreeMap<String, Vec<String>>,
}

impl FieldMappingSpec {
    pub fn from_builtin(profile: &FieldMappingProfile) -> Self {
        let mut entries = BTreeMap::new();
        for e in profile.entries {
            entries.insert(
                e.canonical.to_string(),
                e.source_paths.iter().map(|s| (*s).to_string()).collect(),
            );
        }
        Self {
            name: profile.name.to_string(),
            entries,
        }
    }

    pub fn from_custom(name: impl Into<String>, entries: BTreeMap<String, Vec<String>>) -> Self {
        Self {
            name: name.into(),
            entries,
        }
    }

    /// Resolve a profile by name, consulting operator-configured `custom` profiles first and
    /// falling back to [`builtin_field_mapping`].
    pub fn resolve(
        name: &str,
        custom: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
    ) -> Option<Self> {
        let trimmed = name.trim();
        if let Some(entries) = custom.get(trimmed) {
            return Some(Self::from_custom(trimmed, entries.clone()));
        }
        builtin_field_mapping(trimmed).map(Self::from_builtin)
    }

    pub fn canonical_fields(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    pub fn source_paths_for(&self, canonical: &str) -> Option<&[String]> {
        self.entries.get(canonical).map(Vec::as_slice)
    }

    pub fn resolve_to_source_fields(&self, field: &str) -> Vec<String> {
        if field == "_line" {
            return vec![field.to_string()];
        }
        match self.source_paths_for(field) {
            Some(paths) if !paths.is_empty() => paths.to_vec(),
            _ => vec![field.to_string()],
        }
    }

    pub fn resolve_to_source_field(&self, field: &str) -> String {
        if field == "_line" {
            return field.to_string();
        }
        self.source_paths_for(field)
            .and_then(|paths| paths.first().cloned())
            .unwrap_or_else(|| field.to_string())
    }

    pub fn normalize_row(&self, row: &mut QueryRow) {
        let mut additions: Vec<(String, serde_json::Value)> = Vec::new();
        for (canonical, paths) in &self.entries {
            if row.fields.contains_key(canonical) {
                continue;
            }
            for path in paths {
                if let Some(val) = row.fields.get(path) {
                    if !val.is_null() {
                        additions.push((canonical.clone(), val.clone()));
                        break;
                    }
                }
            }
        }
        for (k, v) in additions {
            row.fields.insert(k, v);
        }
    }
}

/// Borrowed reference to either a static built-in or an owned custom field-mapping profile.
#[derive(Debug, Clone, Copy)]
pub enum FieldMappingRef<'a> {
    Builtin(&'a FieldMappingProfile),
    Custom(&'a FieldMappingSpec),
}

impl<'a> FieldMappingRef<'a> {
    pub fn name(&self) -> &str {
        match self {
            Self::Builtin(p) => p.name,
            Self::Custom(s) => &s.name,
        }
    }

    pub fn resolve_to_source_fields(&self, field: &str) -> Vec<String> {
        match self {
            Self::Builtin(p) => p
                .resolve_to_source_fields(field)
                .into_iter()
                .map(str::to_string)
                .collect(),
            Self::Custom(s) => s.resolve_to_source_fields(field),
        }
    }

    pub fn source_paths_for(&self, canonical: &str) -> Vec<&str> {
        match self {
            Self::Builtin(p) => p
                .source_paths_for(canonical)
                .map(|s| s.to_vec())
                .unwrap_or_default(),
            Self::Custom(s) => s
                .source_paths_for(canonical)
                .map(|v| v.iter().map(String::as_str).collect())
                .unwrap_or_default(),
        }
    }
}

impl<'a> From<&'a FieldMappingProfile> for FieldMappingRef<'a> {
    fn from(p: &'a FieldMappingProfile) -> Self {
        Self::Builtin(p)
    }
}

impl<'a> From<&'a FieldMappingSpec> for FieldMappingRef<'a> {
    fn from(s: &'a FieldMappingSpec) -> Self {
        Self::Custom(s)
    }
}

impl FieldMappingProfile {
    /// All canonical field names exposed by this profile.
    pub fn canonical_fields(&self) -> Vec<&'static str> {
        self.entries.iter().map(|e| e.canonical).collect()
    }

    /// Return all source paths backing `canonical`, if `canonical` is mapped by this profile.
    pub fn source_paths_for(&self, canonical: &str) -> Option<&'static [&'static str]> {
        self.entries
            .iter()
            .find(|e| e.canonical == canonical)
            .map(|e| e.source_paths)
    }

    /// Resolve a filter field name to all mapped source paths if it is a canonical field in this
    /// profile; otherwise return `[field]` unchanged (so raw source field paths still work).
    pub fn resolve_to_source_fields<'a>(&self, field: &'a str) -> Vec<&'a str> {
        if field == "_line" {
            return vec![field];
        }
        match self.source_paths_for(field) {
            Some(paths) if !paths.is_empty() => paths.to_vec(),
            _ => vec![field],
        }
    }

    /// Resolve a filter field name to the primary source path if it is a canonical field in this
    /// profile; otherwise return `field` unchanged (so raw source field paths still work).
    pub fn resolve_to_source_field<'a>(&self, field: &'a str) -> &'a str {
        if field == "_line" {
            return field;
        }
        self.source_paths_for(field)
            .and_then(|paths| paths.first().copied())
            .unwrap_or(field)
    }

    /// Translate canonical field names in `filters` to their primary source paths.
    pub fn translate_filters(&self, filters: &[QueryFilter]) -> Vec<QueryFilter> {
        filters
            .iter()
            .map(|f| QueryFilter {
                field: self.resolve_to_source_field(&f.field).to_string(),
                op: f.op,
                value: f.value.clone(),
            })
            .collect()
    }

    /// Enrich `row.fields` non-destructively with canonical field keys derived from raw fields.
    ///
    /// Existing canonical keys on `row.fields` are preserved, and raw source keys are never removed.
    pub fn normalize_row(&self, row: &mut QueryRow) {
        let mut additions: Vec<(String, serde_json::Value)> = Vec::new();
        for entry in self.entries {
            if row.fields.contains_key(entry.canonical) {
                continue;
            }
            for path in entry.source_paths {
                if let Some(val) = row.fields.get(*path) {
                    if !val.is_null() {
                        additions.push((entry.canonical.to_string(), val.clone()));
                        break;
                    }
                }
            }
        }
        for (k, v) in additions {
            row.fields.insert(k, v);
        }
    }
}

// ---------------------------------------------------------------------------
// Portable detection rule IR
// ---------------------------------------------------------------------------

pub const DEFAULT_RULE_THRESHOLD: u32 = 1;
pub const DEFAULT_RULE_WINDOW_SECS: u64 = 300;
pub const MAX_RULE_WINDOW_SECS: u64 = 86_400;
pub const MAX_RULE_FILTERS: usize = 64;

fn default_rule_threshold() -> u32 {
    DEFAULT_RULE_THRESHOLD
}

fn default_rule_window_secs() -> u64 {
    DEFAULT_RULE_WINDOW_SECS
}

/// Severity classification of a portable detection rule (aligned with Sigma levels).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSeverity {
    Informational,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl RuleSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for RuleSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maximum nesting depth of a [`RuleExpr`] tree (and of a Sigma condition expression).
pub const MAX_RULE_EXPR_DEPTH: usize = 32;

/// Boolean expression tree over [`QueryFilter`] predicates.
///
/// Carries any condition the flat `all_of` / `any_of` / `none_of` buckets of a [`DetectionRule`]
/// cannot express exactly (nested OR groups, negated conjunctions, mixed precedence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleExpr {
    /// Every child must match (an empty list matches).
    All(Vec<RuleExpr>),
    /// At least one child must match (an empty list never matches).
    Any(Vec<RuleExpr>),
    /// The child must not match.
    Not(Box<RuleExpr>),
    /// One typed predicate.
    Pred(QueryFilter),
}

impl RuleExpr {
    /// Evaluate this expression against one row.
    pub fn matches_row(&self, row: &QueryRow, profile: Option<FieldMappingRef<'_>>) -> bool {
        match self {
            Self::All(items) => items.iter().all(|e| e.matches_row(row, profile)),
            Self::Any(items) => items.iter().any(|e| e.matches_row(row, profile)),
            Self::Not(inner) => !inner.matches_row(row, profile),
            Self::Pred(f) => evaluate_filter_mapped(f, row, profile),
        }
    }

    /// Number of predicates in the tree.
    pub fn predicate_count(&self) -> usize {
        match self {
            Self::All(items) | Self::Any(items) => items.iter().map(Self::predicate_count).sum(),
            Self::Not(inner) => inner.predicate_count(),
            Self::Pred(_) => 1,
        }
    }

    /// Nesting depth of the tree (a bare predicate has depth 1).
    pub fn depth(&self) -> usize {
        match self {
            Self::All(items) | Self::Any(items) => {
                1 + items.iter().map(Self::depth).max().unwrap_or(0)
            }
            Self::Not(inner) => 1 + inner.depth(),
            Self::Pred(_) => 1,
        }
    }

    /// Visit every predicate in the tree.
    pub fn for_each_predicate<'a>(&'a self, visit: &mut dyn FnMut(&'a QueryFilter)) {
        match self {
            Self::All(items) | Self::Any(items) => {
                for e in items {
                    e.for_each_predicate(visit);
                }
            }
            Self::Not(inner) => inner.for_each_predicate(visit),
            Self::Pred(f) => visit(f),
        }
    }

    /// Flatten nested `All`/`Any`, unwrap single-child groups, and cancel double negation. The
    /// result matches exactly the same rows.
    pub fn simplified(self) -> RuleExpr {
        match self {
            Self::Pred(f) => Self::Pred(f),
            Self::Not(inner) => match inner.simplified() {
                Self::Not(x) => *x,
                other => Self::Not(Box::new(other)),
            },
            Self::All(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item.simplified() {
                        Self::All(nested) => out.extend(nested),
                        other => out.push(other),
                    }
                }
                if out.len() == 1 {
                    out.remove(0)
                } else {
                    Self::All(out)
                }
            }
            Self::Any(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item.simplified() {
                        Self::Any(nested) => out.extend(nested),
                        other => out.push(other),
                    }
                }
                if out.len() == 1 {
                    out.remove(0)
                } else {
                    Self::Any(out)
                }
            }
        }
    }
}

/// Backend-agnostic detection rule authored and replay-verified against telemetry observations.
///
/// Semantics on one [`QueryRow`]:
/// - Every predicate in `all_of` MUST match;
/// - If `any_of` is non-empty, AT LEAST ONE predicate in `any_of` MUST match;
/// - NO predicate in `none_of` may match;
/// - If `condition` is present, it MUST match as well.
///
/// The rule triggers over an observation/window when at least `threshold` rows match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionRule {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Logical telemetry source (matches `[policy.siem].sources`).
    pub source: String,
    #[serde(default)]
    pub severity: RuleSeverity,
    /// Optional MITRE ATT&CK technique IDs (e.g. `T1552.007`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
    /// Predicates that must ALL match (logical AND).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<QueryFilter>,
    /// Predicates where AT LEAST ONE must match when non-empty (logical OR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<QueryFilter>,
    /// Exclusion predicates: if ANY matches, the row is suppressed (false-positive filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub none_of: Vec<QueryFilter>,
    /// Optional boolean expression tree ANDed with the flat buckets above. Used for conditions the
    /// flat buckets cannot express exactly, such as `(a or b) and (c or d)` or `not (a and b)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<RuleExpr>,
    /// Minimum matching rows required to trigger an alert (default 1).
    #[serde(default = "default_rule_threshold")]
    pub threshold: u32,
    /// Evaluation window in seconds for exported alerting rules (default 300).
    #[serde(default = "default_rule_window_secs")]
    pub window_secs: u64,
    /// Optional entity-scoped grouping fields (rule fires if ANY group key reaches `>= threshold`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_by: Vec<String>,
}

impl DetectionRule {
    /// Validate rule invariants before replay or backend export.
    pub fn validate(&self) -> Result<(), TelemetryError> {
        let id = self.id.trim();
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(TelemetryError::failed(
                "rule id must be 1..=128 ASCII chars in [A-Za-z0-9_.-]",
            ));
        }
        let title = self.title.trim();
        if title.is_empty() || title.len() > 256 || title.contains(['\r', '\n', '\0']) {
            return Err(TelemetryError::failed(
                "rule title must be 1..=256 single-line characters",
            ));
        }
        if let Some(desc) = &self.description {
            if desc.len() > 2048 || desc.contains('\0') {
                return Err(TelemetryError::failed(
                    "rule description must be <= 2048 bytes without NUL",
                ));
            }
        }
        let source = self.source.trim();
        if source.is_empty()
            || !source
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(TelemetryError::failed(format!(
                "invalid rule source '{}'",
                self.source
            )));
        }
        // A rule made only of exclusions (`none_of`, or a negated `condition`) is accepted in every
        // form. Sigma allows `condition: not filter`, and "only negation" cannot be told apart from
        // `neq` / `not_contains` predicates in `all_of`, which were always accepted.
        if self.all_of.is_empty()
            && self.any_of.is_empty()
            && self.none_of.is_empty()
            && self.condition.is_none()
        {
            return Err(TelemetryError::failed(
                "detection rule must specify at least one predicate in `all_of`, `any_of`, `none_of` or `condition`",
            ));
        }
        let mut total_filters = self.all_of.len() + self.any_of.len() + self.none_of.len();
        if let Some(cond) = &self.condition {
            // Depth first: it bounds the recursion of every later walk over the tree.
            if !rule_expr_depth_within(cond, MAX_RULE_EXPR_DEPTH) {
                return Err(TelemetryError::failed(format!(
                    "detection rule `condition` is nested deeper than {MAX_RULE_EXPR_DEPTH} levels"
                )));
            }
            if rule_expr_has_empty_group(cond) {
                return Err(TelemetryError::failed(
                    "detection rule `condition` contains an empty `all` or `any` group",
                ));
            }
            let count = cond.predicate_count();
            total_filters += count;
        }
        if total_filters > MAX_RULE_FILTERS {
            return Err(TelemetryError::failed(format!(
                "detection rule has {total_filters} predicates (max {MAX_RULE_FILTERS})"
            )));
        }
        for f in self
            .all_of
            .iter()
            .chain(self.any_of.iter())
            .chain(self.none_of.iter())
        {
            validate_rule_filter(f)?;
        }
        if let Some(cond) = &self.condition {
            let mut first_err = None;
            cond.for_each_predicate(&mut |f| {
                if first_err.is_none() {
                    first_err = validate_rule_filter(f).err();
                }
            });
            if let Some(e) = first_err {
                return Err(e);
            }
        }
        if self.threshold == 0 {
            return Err(TelemetryError::failed(
                "rule threshold must be greater than zero",
            ));
        }
        if self.window_secs == 0 || self.window_secs > MAX_RULE_WINDOW_SECS {
            return Err(TelemetryError::failed(format!(
                "rule window_secs must be between 1 and {MAX_RULE_WINDOW_SECS}"
            )));
        }
        for tech in &self.mitre_techniques {
            if !is_valid_mitre_technique(tech) {
                return Err(TelemetryError::failed(format!(
                    "invalid MITRE ATT&CK technique id '{tech}' (expected e.g. T1552 or T1552.007)"
                )));
            }
        }
        for field in &self.group_by {
            let f = field.trim();
            if f.is_empty()
                || f == "_line"
                || !f
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            {
                return Err(TelemetryError::failed(format!(
                    "invalid group_by field '{field}'"
                )));
            }
        }
        Ok(())
    }

    /// Wrap this rule as a [`RuleExportRequest`] suitable for `TelemetryBackend::export`.
    pub fn to_export_request(&self) -> Result<RuleExportRequest, TelemetryError> {
        self.validate()?;
        let definition = serde_json::to_value(self).map_err(|e| {
            TelemetryError::failed(format!("failed to serialize detection rule: {e}"))
        })?;
        Ok(RuleExportRequest {
            id: self.id.clone(),
            title: self.title.clone(),
            source: self.source.clone(),
            definition,
        })
    }

    /// Parse and validate a [`DetectionRule`] back out of a [`RuleExportRequest`].
    pub fn from_export_request(req: &RuleExportRequest) -> Result<Self, TelemetryError> {
        let rule: DetectionRule = serde_json::from_value(req.definition.clone()).map_err(|e| {
            TelemetryError::failed(format!("invalid detection rule definition: {e}"))
        })?;
        rule.validate()?;
        if rule.id != req.id || rule.source != req.source {
            return Err(TelemetryError::failed(
                "export request id/source does not match embedded detection rule definition",
            ));
        }
        Ok(rule)
    }
}

/// Whether `expr` nests at most `max` levels deep, without recursing past that bound.
fn rule_expr_depth_within(expr: &RuleExpr, max: usize) -> bool {
    if max == 0 {
        return false;
    }
    match expr {
        RuleExpr::Pred(_) => true,
        RuleExpr::Not(inner) => rule_expr_depth_within(inner, max - 1),
        RuleExpr::All(items) | RuleExpr::Any(items) => items
            .iter()
            .all(|item| rule_expr_depth_within(item, max - 1)),
    }
}

fn rule_expr_has_empty_group(expr: &RuleExpr) -> bool {
    match expr {
        RuleExpr::Pred(_) => false,
        RuleExpr::Not(inner) => rule_expr_has_empty_group(inner),
        RuleExpr::All(items) | RuleExpr::Any(items) => {
            items.is_empty() || items.iter().any(rule_expr_has_empty_group)
        }
    }
}

fn validate_rule_filter(f: &QueryFilter) -> Result<(), TelemetryError> {
    let field = f.field.trim();
    if field.is_empty()
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(TelemetryError::failed(format!(
            "invalid filter field '{}'",
            f.field
        )));
    }
    if f.op != FilterOp::Exists && f.value.is_none() {
        return Err(TelemetryError::failed(format!(
            "filter on '{}' with op {:?} requires a value",
            f.field, f.op
        )));
    }
    if let Some(val) = f.value.as_deref() {
        match f.op {
            FilterOp::Regex | FilterOp::NotRegex => {
                let _ = compile_bounded_regex(val)?;
            }
            FilterOp::ContainsIgnoreCase => {
                let _ = compile_ignore_case_literal(val)?;
            }
            FilterOp::In => {
                let _ = parse_in_values(val)?;
            }
            FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
                let _ = parse_finite_f64(val)?;
            }
            FilterOp::Cidr => {
                let _ = parse_cidr(val)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Compile a bounded regular expression (ReDoS/OOM safe).
pub fn compile_bounded_regex(pattern: &str) -> Result<Regex, TelemetryError> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_FILTER_REGEX_BYTES)
        .build()
        .map_err(|e| TelemetryError::failed(format!("invalid regex pattern '{pattern}': {e}")))
}

/// Compile the matcher of a `contains_ignore_case` filter: `needle` as a literal, searched
/// anywhere, under Unicode *simple* case folding.
///
/// This is the folding RE2 (Loki) applies for `(?i)` and the one the Elastic export spells out
/// character by character, so replay and the exported queries agree. Full lowercasing
/// (`str::to_lowercase`) differs from it for characters such as U+017F, U+0130 and U+03C2.
pub fn compile_ignore_case_literal(needle: &str) -> Result<Regex, TelemetryError> {
    compile_bounded_regex(&format!("(?i){}", regex::escape(needle)))
}

/// Whether the regex `pattern` (as replay searches it) matches the empty string.
pub fn regex_matches_empty(pattern: &str) -> Result<bool, TelemetryError> {
    Ok(compile_bounded_regex(pattern)?.is_match(""))
}

/// Parse a finite floating-point number for numeric comparison filters (`gt`/`gte`/`lt`/`lte`).
pub fn parse_finite_f64(raw: &str) -> Result<f64, TelemetryError> {
    let parsed = raw.trim().parse::<f64>().map_err(|e| {
        TelemetryError::failed(format!("invalid numeric filter value '{raw}': {e}"))
    })?;
    if !parsed.is_finite() {
        return Err(TelemetryError::failed(format!(
            "numeric filter value '{raw}' must be finite"
        )));
    }
    Ok(parsed)
}

/// Parse a `FilterOp::In` value list from either a JSON array (`["a","b"]`) or comma-separated values.
pub fn parse_in_values(raw: &str) -> Result<Vec<String>, TelemetryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TelemetryError::failed(
            "`in` filter value must contain at least one element",
        ));
    }
    if trimmed.starts_with('[') {
        let arr: Vec<serde_json::Value> = serde_json::from_str(trimmed).map_err(|e| {
            TelemetryError::failed(format!("invalid JSON array for `in` filter: {e}"))
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            match item {
                serde_json::Value::String(s) => out.push(s),
                serde_json::Value::Number(n) => out.push(n.to_string()),
                serde_json::Value::Bool(b) => out.push(b.to_string()),
                other => {
                    return Err(TelemetryError::failed(format!(
                        "`in` filter array elements must be scalar values, got {other}"
                    )));
                }
            }
        }
        if out.is_empty() {
            return Err(TelemetryError::failed(
                "`in` filter array must not be empty",
            ));
        }
        return Ok(out);
    }
    let out: Vec<String> = trimmed
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if out.is_empty() {
        return Err(TelemetryError::failed(
            "`in` filter value must contain at least one non-empty element",
        ));
    }
    Ok(out)
}

/// Parse an IPv4 or IPv6 CIDR block (`<addr>/<prefix_len>`).
pub fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), TelemetryError> {
    let trimmed = raw.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
        TelemetryError::failed(format!("invalid CIDR '{raw}' (expected <ip>/<prefix_len>)"))
    })?;
    let addr: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|e| TelemetryError::failed(format!("invalid IP in CIDR '{raw}': {e}")))?;
    let prefix: u8 = prefix_str.trim().parse().map_err(|e| {
        TelemetryError::failed(format!("invalid prefix length in CIDR '{raw}': {e}"))
    })?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(TelemetryError::failed(format!(
            "CIDR prefix /{prefix} exceeds max /{max_prefix} for '{raw}'"
        )));
    }
    Ok((addr, prefix))
}

/// Check whether `candidate` IP address falls within the `(network, prefix_len)` CIDR block.
pub fn ip_in_cidr(candidate: IpAddr, network: IpAddr, prefix_len: u8) -> bool {
    match (candidate, network) {
        (IpAddr::V4(c), IpAddr::V4(n)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u32 << (32 - prefix_len);
            (u32::from(c) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(c), IpAddr::V6(n)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u128 << (128 - prefix_len);
            (u128::from(c) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

pub fn is_valid_mitre_technique(raw: &str) -> bool {
    let s = raw.trim();
    let Some(rest) = s.strip_prefix('T').or_else(|| s.strip_prefix('t')) else {
        return false;
    };
    match rest.split_once('.') {
        Some((major, sub)) => {
            major.len() == 4
                && major.bytes().all(|b| b.is_ascii_digit())
                && sub.len() == 3
                && sub.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()),
    }
}

// ---------------------------------------------------------------------------
// Deterministic rule evaluation & replay verification
// ---------------------------------------------------------------------------

/// Result of evaluating a [`DetectionRule`] over a slice of telemetry rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvalResult {
    pub total_rows: usize,
    pub matched_count: usize,
    pub matched_indices: Vec<usize>,
    pub triggered: bool,
    /// Per-group match counts when `rule.group_by` is non-empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_counts: BTreeMap<String, usize>,
}

/// Per-control-observation replay outcome inside [`RuleReplayReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReplaySummary {
    pub observation_id: String,
    pub total_rows: usize,
    pub matched_rows: usize,
    pub triggered: bool,
}

/// Harness-computed verdict for replaying a [`DetectionRule`] against persisted observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleReplayVerdict {
    /// Triggered on a strongly joined positive observation and stayed silent on a distinct control.
    Verified,
    /// Triggered on a strongly joined positive observation, but no control observation was tested.
    TruePositiveOnly,
    /// Triggered on the positive observation AND also fired on the benign control observation.
    Noisy,
    /// Triggered on the positive observation, but its join was only `time_window` or `unjoined`.
    WeakJoin,
    /// Did not meet threshold on the positive observation.
    Missed,
}

impl RuleReplayVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::TruePositiveOnly => "true_positive_only",
            Self::Noisy => "noisy",
            Self::WeakJoin => "weak_join",
            Self::Missed => "missed",
        }
    }
}

impl fmt::Display for RuleReplayVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured, harness-verified outcome of `siem_rule_test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReplayReport {
    pub rule_id: String,
    pub source: String,
    pub field_mapping: Option<String>,
    pub positive_observation_id: String,
    pub positive_join_kind: JoinKind,
    pub positive_total_rows: usize,
    pub positive_matched_rows: usize,
    pub positive_matched_indices: Vec<usize>,
    pub positive_triggered: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub positive_group_counts: BTreeMap<String, usize>,
    pub control_observation_id: Option<String>,
    pub control_total_rows: Option<usize>,
    pub control_matched_rows: Option<usize>,
    pub control_triggered: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_results: Vec<ControlReplaySummary>,
    pub threshold: u32,
    pub verdict: RuleReplayVerdict,
    pub summary: String,
}

/// Durable persisted record of one `siem_rule_test` evaluation in the observation store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTestRecord {
    pub id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    pub call_id: String,
    pub rule_id: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
    pub positive_observation_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_observation_ids: Vec<String>,
    pub verdict: RuleReplayVerdict,
    pub report: RuleReplayReport,
    pub created_at: String,
}

/// Durable persisted record of one `siem_coverage` classification in the observation store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRecord {
    pub id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    pub call_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
    pub assessment: CoverageAssessment,
    pub created_at: String,
}

/// Evaluate one [`QueryFilter`] against a single [`QueryRow`], consulting `profile` aliases when
/// `filter.field` is a canonical name.
pub fn evaluate_filter(
    filter: &QueryFilter,
    row: &QueryRow,
    profile: Option<&FieldMappingProfile>,
) -> bool {
    evaluate_filter_mapped(filter, row, profile.map(FieldMappingRef::Builtin))
}

/// Evaluate one [`QueryFilter`] against a single [`QueryRow`] with either a built-in or custom
/// field-mapping profile.
pub fn evaluate_filter_mapped(
    filter: &QueryFilter,
    row: &QueryRow,
    profile: Option<FieldMappingRef<'_>>,
) -> bool {
    if filter.field == "_line" {
        return eval_str_op(
            filter.op,
            Some(row.raw_line.as_str()),
            filter.value.as_deref(),
        );
    }
    let values = resolve_row_values(row, &filter.field, profile);
    match filter.op {
        FilterOp::Exists => values.iter().any(|v| !v.is_empty()),
        FilterOp::Eq => {
            let Some(expected) = filter.value.as_deref() else {
                return false;
            };
            values.iter().any(|v| v == expected)
        }
        FilterOp::Contains => {
            let Some(needle) = filter.value.as_deref() else {
                return false;
            };
            values.iter().any(|v| v.contains(needle))
        }
        FilterOp::ContainsIgnoreCase => {
            let Some(needle) = filter.value.as_deref() else {
                return false;
            };
            let Ok(re) = compile_ignore_case_literal(needle) else {
                return false;
            };
            values.iter().any(|v| re.is_match(v))
        }
        FilterOp::Prefix => {
            let Some(prefix) = filter.value.as_deref() else {
                return false;
            };
            values.iter().any(|v| v.starts_with(prefix))
        }
        FilterOp::Neq => {
            let Some(expected) = filter.value.as_deref() else {
                return false;
            };
            if values.is_empty() {
                !expected.is_empty()
            } else {
                values.iter().all(|v| v != expected)
            }
        }
        FilterOp::NotContains => {
            let Some(needle) = filter.value.as_deref() else {
                return false;
            };
            values.iter().all(|v| !v.contains(needle))
        }
        FilterOp::Regex => {
            let Some(pat) = filter.value.as_deref() else {
                return false;
            };
            let Ok(re) = compile_bounded_regex(pat) else {
                return false;
            };
            values.iter().any(|v| re.is_match(v))
        }
        FilterOp::NotRegex => {
            let Some(pat) = filter.value.as_deref() else {
                return false;
            };
            let Ok(re) = compile_bounded_regex(pat) else {
                return false;
            };
            values.iter().all(|v| !re.is_match(v))
        }
        FilterOp::In => {
            let Some(raw) = filter.value.as_deref() else {
                return false;
            };
            let Ok(items) = parse_in_values(raw) else {
                return false;
            };
            values.iter().any(|v| items.iter().any(|item| v == item))
        }
        FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
            let Some(raw) = filter.value.as_deref() else {
                return false;
            };
            let Ok(rhs) = parse_finite_f64(raw) else {
                return false;
            };
            values.iter().any(|v| {
                v.trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite())
                    .is_some_and(|lhs| match filter.op {
                        FilterOp::Gt => lhs > rhs,
                        FilterOp::Gte => lhs >= rhs,
                        FilterOp::Lt => lhs < rhs,
                        FilterOp::Lte => lhs <= rhs,
                        _ => false,
                    })
            })
        }
        FilterOp::Cidr => {
            let Some(raw) = filter.value.as_deref() else {
                return false;
            };
            let Ok((net, prefix)) = parse_cidr(raw) else {
                return false;
            };
            values.iter().any(|v| {
                v.trim()
                    .parse::<IpAddr>()
                    .ok()
                    .is_some_and(|ip| ip_in_cidr(ip, net, prefix))
            })
        }
    }
}

fn eval_str_op(op: FilterOp, actual: Option<&str>, expected: Option<&str>) -> bool {
    match op {
        FilterOp::Exists => actual.is_some_and(|s| !s.is_empty()),
        FilterOp::Eq => matches!((actual, expected), (Some(a), Some(e)) if a == e),
        FilterOp::Neq => match (actual, expected) {
            (Some(a), Some(e)) => a != e,
            (None, Some(e)) => !e.is_empty(),
            _ => false,
        },
        FilterOp::Contains => matches!((actual, expected), (Some(a), Some(e)) if a.contains(e)),
        FilterOp::NotContains => match (actual, expected) {
            (Some(a), Some(e)) => !a.contains(e),
            (None, Some(_)) => true,
            _ => false,
        },
        FilterOp::ContainsIgnoreCase => match (actual, expected) {
            (Some(a), Some(e)) => compile_ignore_case_literal(e).is_ok_and(|re| re.is_match(a)),
            _ => false,
        },
        FilterOp::Prefix => matches!((actual, expected), (Some(a), Some(e)) if a.starts_with(e)),
        FilterOp::Regex => match (actual, expected) {
            (Some(a), Some(p)) => compile_bounded_regex(p).is_ok_and(|re| re.is_match(a)),
            _ => false,
        },
        FilterOp::NotRegex => match (actual, expected) {
            (Some(a), Some(p)) => compile_bounded_regex(p).is_ok_and(|re| !re.is_match(a)),
            (None, Some(p)) => compile_bounded_regex(p).is_ok(),
            _ => false,
        },
        FilterOp::In => match (actual, expected) {
            (Some(a), Some(raw)) => parse_in_values(raw).is_ok_and(|v| v.iter().any(|x| x == a)),
            _ => false,
        },
        FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => match (actual, expected) {
            (Some(a), Some(raw)) => {
                let (Ok(lhs), Ok(rhs)) = (parse_finite_f64(a), parse_finite_f64(raw)) else {
                    return false;
                };
                match op {
                    FilterOp::Gt => lhs > rhs,
                    FilterOp::Gte => lhs >= rhs,
                    FilterOp::Lt => lhs < rhs,
                    FilterOp::Lte => lhs <= rhs,
                    _ => false,
                }
            }
            _ => false,
        },
        FilterOp::Cidr => match (actual, expected) {
            (Some(a), Some(raw)) => {
                let (Ok(ip), Ok((net, prefix))) = (a.trim().parse::<IpAddr>(), parse_cidr(raw))
                else {
                    return false;
                };
                ip_in_cidr(ip, net, prefix)
            }
            _ => false,
        },
    }
}

fn resolve_row_values(
    row: &QueryRow,
    field: &str,
    profile: Option<FieldMappingRef<'_>>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = row.fields.get(field) {
        collect_json_strings(v, &mut out);
    }
    if out.is_empty() {
        if let Some(p) = profile {
            for path in p.source_paths_for(field) {
                if let Some(v) = row.fields.get(path) {
                    collect_json_strings(v, &mut out);
                    if !out.is_empty() {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Null => {}
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Bool(b) => out.push(b.to_string()),
        serde_json::Value::Number(n) => out.push(n.to_string()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(_) => out.push(val.to_string()),
    }
}

/// Evaluate `rule` against a single row.
pub fn rule_matches_row(
    rule: &DetectionRule,
    row: &QueryRow,
    profile: Option<&FieldMappingProfile>,
) -> bool {
    rule_matches_row_mapped(rule, row, profile.map(FieldMappingRef::Builtin))
}

/// Evaluate `rule` against a single row with either a built-in or custom field-mapping profile.
pub fn rule_matches_row_mapped(
    rule: &DetectionRule,
    row: &QueryRow,
    profile: Option<FieldMappingRef<'_>>,
) -> bool {
    if !rule
        .all_of
        .iter()
        .all(|f| evaluate_filter_mapped(f, row, profile))
    {
        return false;
    }
    if !rule.any_of.is_empty()
        && !rule
            .any_of
            .iter()
            .any(|f| evaluate_filter_mapped(f, row, profile))
    {
        return false;
    }
    if rule
        .none_of
        .iter()
        .any(|f| evaluate_filter_mapped(f, row, profile))
    {
        return false;
    }
    rule.condition
        .as_ref()
        .is_none_or(|cond| cond.matches_row(row, profile))
}

/// Evaluate `rule` deterministically across `rows`.
pub fn evaluate_rule(
    rule: &DetectionRule,
    rows: &[QueryRow],
    profile: Option<&FieldMappingProfile>,
) -> RuleEvalResult {
    evaluate_rule_mapped(rule, rows, profile.map(FieldMappingRef::Builtin))
}

/// Evaluate `rule` deterministically across `rows` with optional `group_by` entity aggregation
/// and built-in or custom field mapping.
pub fn evaluate_rule_mapped(
    rule: &DetectionRule,
    rows: &[QueryRow],
    profile: Option<FieldMappingRef<'_>>,
) -> RuleEvalResult {
    let mut matched_indices = Vec::new();
    let mut group_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, row) in rows.iter().enumerate() {
        if rule_matches_row_mapped(rule, row, profile) {
            matched_indices.push(idx);
            if !rule.group_by.is_empty() {
                let key = rule
                    .group_by
                    .iter()
                    .map(|field| {
                        let vals = resolve_row_values(row, field, profile);
                        let val = vals.first().map(String::as_str).unwrap_or("");
                        format!("{field}={val}")
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                *group_counts.entry(key).or_insert(0) += 1;
            }
        }
    }
    let matched_count = matched_indices.len();
    let triggered = if rule.group_by.is_empty() {
        matched_count >= rule.threshold as usize
    } else {
        group_counts
            .values()
            .any(|&count| count >= rule.threshold as usize)
    };
    RuleEvalResult {
        total_rows: rows.len(),
        matched_count,
        matched_indices,
        triggered,
        group_counts,
    }
}

/// Replay `rule` against a positive [`Observation`] and an optional benign control [`Observation`].
///
/// Fails closed if `rule` is invalid, if observation sources do not match `rule.source`, or if
/// `control` has the same observation ID as `positive`.
pub fn replay_rule(
    rule: &DetectionRule,
    positive: &Observation,
    control: Option<&Observation>,
    profile: Option<&FieldMappingProfile>,
) -> Result<RuleReplayReport, TelemetryError> {
    let controls: Vec<&Observation> = control.into_iter().collect();
    replay_rule_multi(
        rule,
        positive,
        &controls,
        profile.map(FieldMappingRef::Builtin),
    )
}

/// Replay `rule` against a positive [`Observation`] and zero or more distinct benign control
/// [`Observation`]s (multi-control FP testing), supporting both built-in and custom field profiles.
pub fn replay_rule_multi(
    rule: &DetectionRule,
    positive: &Observation,
    controls: &[&Observation],
    profile: Option<FieldMappingRef<'_>>,
) -> Result<RuleReplayReport, TelemetryError> {
    rule.validate()?;
    if positive.source != rule.source {
        return Err(TelemetryError::failed(format!(
            "positive observation '{}' has source '{}', expected rule source '{}'",
            positive.id, positive.source, rule.source
        )));
    }
    let mut seen_ctrl_ids = BTreeSet::new();
    for ctrl in controls {
        if ctrl.id == positive.id {
            return Err(TelemetryError::failed(
                "control observation must be distinct from the positive observation",
            ));
        }
        if !seen_ctrl_ids.insert(ctrl.id.as_str()) {
            return Err(TelemetryError::failed(format!(
                "duplicate control observation '{}'",
                ctrl.id
            )));
        }
        if ctrl.source != rule.source {
            return Err(TelemetryError::failed(format!(
                "control observation '{}' has source '{}', expected rule source '{}'",
                ctrl.id, ctrl.source, rule.source
            )));
        }
    }

    let pos_eval = evaluate_rule_mapped(rule, &positive.rows, profile);
    let mut control_results = Vec::with_capacity(controls.len());
    for ctrl in controls {
        let ce = evaluate_rule_mapped(rule, &ctrl.rows, profile);
        control_results.push(ControlReplaySummary {
            observation_id: ctrl.id.to_string(),
            total_rows: ce.total_rows,
            matched_rows: ce.matched_count,
            triggered: ce.triggered,
        });
    }

    let strong_join = matches!(
        positive.join.kind,
        JoinKind::HarnessMarker | JoinKind::TargetIdentity
    );

    let first_noisy = control_results.iter().find(|c| c.triggered);
    let any_ctrl_triggered = first_noisy.is_some();
    let total_ctrl_rows: usize = control_results.iter().map(|c| c.total_rows).sum();
    let total_ctrl_matched: usize = control_results.iter().map(|c| c.matched_rows).sum();

    let (verdict, summary) = if !pos_eval.triggered {
        (
            RuleReplayVerdict::Missed,
            format!(
                "rule '{}' missed: matched {}/{} rows on positive observation '{}' (threshold {})",
                rule.id, pos_eval.matched_count, pos_eval.total_rows, positive.id, rule.threshold
            ),
        )
    } else if let Some(noisy) = first_noisy {
        (
            RuleReplayVerdict::Noisy,
            format!(
                "rule '{}' is noisy: triggered on positive '{}' ({}/{}) AND false-positived on control '{}' ({}/{})",
                rule.id,
                positive.id,
                pos_eval.matched_count,
                pos_eval.total_rows,
                noisy.observation_id,
                noisy.matched_rows,
                noisy.total_rows
            ),
        )
    } else if !strong_join {
        (
            RuleReplayVerdict::WeakJoin,
            format!(
                "rule '{}' matched {}/{} rows on '{}', but positive observation join is {:?} (need harness_marker or target_identity to verify)",
                rule.id, pos_eval.matched_count, pos_eval.total_rows, positive.id, positive.join.kind
            ),
        )
    } else if !control_results.is_empty() {
        let ctrl_desc = if control_results.len() == 1 {
            format!(
                "control '{}' ({}/{} rows)",
                control_results[0].observation_id,
                control_results[0].matched_rows,
                control_results[0].total_rows
            )
        } else {
            format!(
                "{} controls ({}/{} rows total)",
                control_results.len(),
                total_ctrl_matched,
                total_ctrl_rows
            )
        };
        (
            RuleReplayVerdict::Verified,
            format!(
                "rule '{}' verified: triggered on positive '{}' ({}/{} rows, join={:?}) and stayed silent on {ctrl_desc}",
                rule.id,
                positive.id,
                pos_eval.matched_count,
                pos_eval.total_rows,
                positive.join.kind
            ),
        )
    } else {
        (
            RuleReplayVerdict::TruePositiveOnly,
            format!(
                "rule '{}' matched positive '{}' ({}/{} rows, join={:?}), but no control observation was tested for false positives",
                rule.id,
                positive.id,
                pos_eval.matched_count,
                pos_eval.total_rows,
                positive.join.kind
            ),
        )
    };

    let (control_observation_id, control_total_rows, control_matched_rows, control_triggered) =
        if control_results.is_empty() {
            (None, None, None, None)
        } else {
            let primary_id = first_noisy
                .unwrap_or(&control_results[0])
                .observation_id
                .clone();
            (
                Some(primary_id),
                Some(total_ctrl_rows),
                Some(total_ctrl_matched),
                Some(any_ctrl_triggered),
            )
        };

    Ok(RuleReplayReport {
        rule_id: rule.id.clone(),
        source: rule.source.clone(),
        field_mapping: profile.map(|p| p.name().to_string()),
        positive_observation_id: positive.id.to_string(),
        positive_join_kind: positive.join.kind,
        positive_total_rows: pos_eval.total_rows,
        positive_matched_rows: pos_eval.matched_count,
        positive_matched_indices: pos_eval.matched_indices,
        positive_triggered: pos_eval.triggered,
        positive_group_counts: pos_eval.group_counts,
        control_observation_id,
        control_total_rows,
        control_matched_rows,
        control_triggered,
        control_results,
        threshold: rule.threshold,
        verdict,
        summary,
    })
}

// ---------------------------------------------------------------------------
// Detection-coverage assessment
// ---------------------------------------------------------------------------

/// Harness-computed purple-team detection coverage classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// Post-latency query completed cleanly with zero matching telemetry rows.
    TelemetryBlindspot,
    /// Telemetry observed the action, but no existing alert or verified detection rule covers it.
    TelemetryOnly,
    /// Telemetry observed the action with a strong join AND the rule under test either passed
    /// positive + control replay (`RuleReplayVerdict::Verified`), or matched in replay
    /// (`TruePositiveOnly`) and raised a live, firing alert inside the action window.
    DetectionVerified,
}

impl CoverageState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TelemetryBlindspot => "telemetry_blindspot",
            Self::TelemetryOnly => "telemetry_only",
            Self::DetectionVerified => "detection_verified",
        }
    }
}

impl fmt::Display for CoverageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic coverage assessment built from harness-verified observations and replay receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageAssessment {
    pub state: CoverageState,
    pub action_receipt_id: String,
    pub positive_observation_id: String,
    pub source: String,
    pub row_count: usize,
    pub join_kind: JoinKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_row_count: Option<usize>,
    /// Alert rows that belong to the rule under test and started inside the action's window.
    /// Only these can verify a detection; `alert_row_count` is every row in the observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_matched_rows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_verdict: Option<RuleReplayVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Set when the live alert and the replay verdict contradict each other (the rule's alert
    /// fired although replay says the rule missed the action or is noisy). The assessment then
    /// takes the conservative state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disagreement: Option<String>,
    pub detail: String,
}

/// How long after the end of the action's telemetry window an alert may start and still be
/// attributed to the action (rule evaluation interval plus alert `for:` delay).
pub const ALERT_ACTION_GRACE_SECS: i64 = 300;

/// Row field carrying the id of the rule that raised an alert (set by `siem_alerts`).
pub const ALERT_RULE_ID_FIELD: &str = "alert.rule_id";
/// Row field carrying the RFC-3339 time the alert started (set by `siem_alerts` only when the
/// backend reported one, never a fallback).
pub const ALERT_STARTS_AT_FIELD: &str = "alert.starts_at";

/// Row field carrying the alert state the backend reported (set by `siem_alerts`).
pub const ALERT_STATE_FIELD: &str = "alert.state";

/// Source name of the observations `siem_alerts` records. It is reserved: no telemetry query may
/// use it, so an observation carrying it was produced by the alerts query and its `alert.*`
/// fields were set by the harness, not flattened out of a log line.
pub const ALERT_OBSERVATION_SOURCE: &str = "_alerts";

/// Whether `obs` was recorded by the alerts query (`siem_alerts`), judged by its recorded
/// source and query, never by the fields its rows carry.
pub fn is_alert_observation(obs: &Observation) -> bool {
    obs.source == ALERT_OBSERVATION_SOURCE
        && obs.query.source == ALERT_OBSERVATION_SOURCE
        && obs.query.filters.is_empty()
}

/// Whether an alert state means the alert is firing now and reaching its receivers.
///
/// Alertmanager reports `active` (as opposed to `suppressed` for silenced or inhibited alerts
/// and `unprocessed`); Elastic alert documents report `active`, and `firing` is what bee records
/// for an alert document that carries no status at all.
pub fn is_firing_alert_state(state: &str) -> bool {
    let state = state.trim();
    state.eq_ignore_ascii_case("active") || state.eq_ignore_ascii_case("firing")
}

/// Count the rows of an alert observation that were raised by `rule_id`, are firing, and started
/// inside `window` (extended by [`ALERT_ACTION_GRACE_SECS`] at the end).
///
/// A row without a rule id, without a firing state or without a parseable start time never
/// counts: an alert that cannot be tied to the rule and the action, or that is silenced,
/// inhibited or closed, is not evidence that the action was detected.
pub fn count_alert_rows_for_rule(
    alert: &Observation,
    rule_id: &str,
    window: &QueryWindow,
) -> Result<usize, TelemetryError> {
    let (start, end) = window.parse_bounds()?;
    let end = end.saturating_add(time::Duration::seconds(ALERT_ACTION_GRACE_SECS));
    let field_str = |row: &QueryRow, key: &str| -> Option<String> {
        match row.fields.get(key) {
            Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    };
    Ok(alert
        .rows
        .iter()
        .filter(|row| {
            let Some(row_rule) = field_str(row, ALERT_RULE_ID_FIELD) else {
                return false;
            };
            if row_rule != rule_id {
                return false;
            }
            if !field_str(row, ALERT_STATE_FIELD).is_some_and(|s| is_firing_alert_state(&s)) {
                return false;
            }
            let Some(started) = field_str(row, ALERT_STARTS_AT_FIELD)
                .and_then(|ts| OffsetDateTime::parse(&ts, &Rfc3339).ok())
            else {
                return false;
            };
            started >= start && started <= end
        })
        .count())
}

/// Classify purple-team coverage strictly from persisted harness evidence (never model prose).
///
/// A live alert observation counts only through rows that were raised by the rule under test
/// (the rule id of `rule_verdict`), are firing, and started inside the positive observation's
/// query window. An alert that is merely active, such as an always-firing watchdog, never counts.
///
/// The alert observation must be one recorded by the alerts query and must not be the positive
/// observation itself. A live alert never overrides replay: it verifies the detection only when
/// replay also matched the action (`Verified` or `TruePositiveOnly`). When the alert fired but
/// replay says `Missed` or `Noisy`, the state stays `TelemetryOnly` and the contradiction is
/// reported in `disagreement`.
pub fn assess_coverage(
    action_receipt_id: &str,
    positive: &Observation,
    alert: Option<&Observation>,
    rule_verdict: Option<(String, RuleReplayVerdict)>,
) -> Result<CoverageAssessment, TelemetryError> {
    if let Some(obs_receipt) = positive.action_receipt_id.as_deref() {
        if obs_receipt != action_receipt_id {
            return Err(TelemetryError::failed(format!(
                "positive observation '{}' belongs to receipt '{}', not '{}'",
                positive.id, obs_receipt, action_receipt_id
            )));
        }
    }
    if is_alert_observation(positive) {
        return Err(TelemetryError::failed(format!(
            "positive observation '{}' is an alert observation; coverage needs a telemetry observation from `siem_query`",
            positive.id
        )));
    }
    if let Some(a) = alert {
        if a.id == positive.id {
            return Err(TelemetryError::failed(format!(
                "alert observation '{}' is the positive observation; an alert observation must come from a separate `siem_alerts` query",
                a.id
            )));
        }
        if !is_alert_observation(a) {
            return Err(TelemetryError::failed(format!(
                "observation '{}' (source '{}') was not recorded by `siem_alerts` and cannot be used as an alert observation",
                a.id, a.source
            )));
        }
        if let Some(obs_receipt) = a.action_receipt_id.as_deref() {
            if obs_receipt != action_receipt_id {
                return Err(TelemetryError::failed(format!(
                    "alert observation '{}' belongs to receipt '{}', not '{}'",
                    a.id, obs_receipt, action_receipt_id
                )));
            }
        }
    }
    let strong_join = matches!(
        positive.join.kind,
        JoinKind::HarnessMarker | JoinKind::TargetIdentity
    );
    let rule_id_under_test = rule_verdict
        .as_ref()
        .map(|(id, _)| id.as_str())
        .filter(|id| !id.is_empty());
    let alert_matched_rows = match (alert, rule_id_under_test) {
        (Some(a), Some(rid)) => Some(count_alert_rows_for_rule(a, rid, &positive.query.window)?),
        (Some(_), None) => Some(0),
        (None, _) => None,
    };
    let live_alert_rows = alert_matched_rows.filter(|n| *n > 0);
    let replay_verdict = rule_verdict.as_ref().map(|(_, v)| *v);
    let verified_basis = if strong_join {
        match (alert, live_alert_rows, rule_id_under_test, replay_verdict) {
            (_, _, Some(rid), Some(RuleReplayVerdict::Verified)) => Some(match live_alert_rows {
                Some(n) => format!(
                    "verified detection rule '{rid}' and {n} live alert rows for it inside the action window"
                ),
                None => format!("verified detection rule '{rid}'"),
            }),
            (Some(a), Some(n), Some(rid), Some(RuleReplayVerdict::TruePositiveOnly)) => {
                Some(format!(
                    "live alert observation '{}' ({n} firing alert rows for rule '{rid}' inside the action window; replay matched the action)",
                    a.id
                ))
            }
            _ => None,
        }
    } else {
        None
    };
    // The alert fired for the rule, yet replay says the rule does not detect the action cleanly.
    let disagreement = match (live_alert_rows, rule_id_under_test, replay_verdict) {
        (Some(n), Some(rid), Some(v @ (RuleReplayVerdict::Missed | RuleReplayVerdict::Noisy))) => {
            Some(format!(
                "{n} live alert rows fired for rule '{rid}' inside the action window, but its replay verdict is '{v}'; the deployed rule and the replayed rule disagree, so the live alert does not verify the detection"
            ))
        }
        _ => None,
    };

    let (state, detail) = if positive.rows.is_empty() {
        (
            CoverageState::TelemetryBlindspot,
            format!(
                "completed query on '{}' recorded 0 rows for action '{}' — telemetry blindspot",
                positive.source, action_receipt_id
            ),
        )
    } else if let Some(basis) = verified_basis {
        (
            CoverageState::DetectionVerified,
            format!(
                "observed {} rows on '{}' (join={:?}) with {basis}",
                positive.rows.len(),
                positive.source,
                positive.join.kind
            ),
        )
    } else {
        let alert_note = match (alert, rule_id_under_test) {
            (Some(_), Some(_)) if disagreement.is_some() => {
                format!("; {}", disagreement.as_deref().unwrap_or_default())
            }
            (Some(a), Some(rid)) if live_alert_rows.is_none() => format!(
                "; alert observation '{}' has {} rows but none firing for rule '{rid}' inside the action window",
                a.id,
                a.rows.len()
            ),
            (Some(_), Some(_)) => String::new(),
            (Some(a), None) => format!(
                "; alert observation '{}' cannot count without a `siem_rule_test` receipt naming the rule under test",
                a.id
            ),
            (None, _) => String::new(),
        };
        let gap_reason = if !strong_join {
            format!(
                "join is {:?} (need harness_marker or target_identity before verifying detection)",
                positive.join.kind
            )
        } else if let Some((ref rid, rv)) = rule_verdict {
            format!("candidate rule '{rid}' replay verdict is '{rv}' (not verified)")
        } else {
            "no alert fired and no verified detection rule covers this telemetry yet".to_string()
        };
        (
            CoverageState::TelemetryOnly,
            format!(
                "observed {} rows on '{}' (join={:?}), but {gap_reason}{alert_note}",
                positive.rows.len(),
                positive.source,
                positive.join.kind
            ),
        )
    };

    Ok(CoverageAssessment {
        state,
        action_receipt_id: action_receipt_id.to_string(),
        positive_observation_id: positive.id.to_string(),
        source: positive.source.clone(),
        row_count: positive.rows.len(),
        join_kind: positive.join.kind,
        alert_observation_id: alert.map(|a| a.id.to_string()),
        alert_row_count: alert.map(|a| a.rows.len()),
        alert_matched_rows,
        rule_id: rule_verdict.as_ref().map(|(id, _)| id.clone()),
        rule_verdict: rule_verdict.map(|(_, v)| v),
        disagreement,
        detail,
    })
}

// ---------------------------------------------------------------------------
// Portable Sigma YAML renderer (zero external YAML crate required)
// ---------------------------------------------------------------------------

/// Render a validated [`DetectionRule`] as a portable Sigma v2 YAML document.
///
/// The output re-imports through [`DetectionRule::from_sigma_yaml`] to a rule that matches the
/// same rows. Predicates that share a Sigma key are written to separate selection blocks, because
/// a YAML list under one key means OR in Sigma. A rule that Sigma cannot express exactly is
/// refused with an error.
pub fn render_sigma_yaml(rule: &DetectionRule) -> Result<ExportedRule, TelemetryError> {
    rule.validate()?;
    let mut out = String::new();
    out.push_str(&format!("title: {}\n", yaml_quote(&rule.title)));
    out.push_str(&format!("id: {}\n", yaml_quote(&rule.id)));
    out.push_str("status: experimental\n");
    if let Some(desc) = &rule.description {
        if !desc.trim().is_empty() {
            out.push_str(&format!("description: {}\n", yaml_quote(desc.trim())));
        }
    }
    out.push_str("logsource:\n");
    out.push_str(&format!("  service: {}\n", yaml_quote(&rule.source)));
    out.push_str("detection:\n");

    let mut cond_parts: Vec<String> = Vec::new();

    // `all_of`: one mapping block is an AND of its keys. A key may appear once per block, so a
    // second predicate with the same key goes to the next block.
    let mut all_blocks: Vec<Vec<(String, String)>> = Vec::new();
    for f in &rule.all_of {
        let (key, val) = sigma_predicate_kv(f)?;
        match all_blocks
            .iter_mut()
            .find(|block| block.iter().all(|(k, _)| *k != key))
        {
            Some(block) => block.push((key, val)),
            None => all_blocks.push(vec![(key, val)]),
        }
    }
    for (idx, block) in all_blocks.iter().enumerate() {
        let name = if idx == 0 {
            "selection_all".to_string()
        } else {
            format!("selection_all_{}", idx + 1)
        };
        out.push_str(&format!("  {name}:\n"));
        for (key, val) in block {
            out.push_str(&format!("    {key}: {val}\n"));
        }
        cond_parts.push(name);
    }
    if !rule.any_of.is_empty() {
        out.push_str("  selection_any:\n");
        for f in &rule.any_of {
            let (key, val) = sigma_predicate_kv(f)?;
            out.push_str(&format!("    - {key}: {val}\n"));
        }
        cond_parts.push("selection_any".to_string());
    }
    if !rule.none_of.is_empty() {
        out.push_str("  filter_exclude:\n");
        for f in &rule.none_of {
            let (key, val) = sigma_predicate_kv(f)?;
            out.push_str(&format!("    - {key}: {val}\n"));
        }
        cond_parts.push("not filter_exclude".to_string());
    }
    if let Some(cond) = &rule.condition {
        let mut counter = 0usize;
        let text = write_sigma_condition_expr(&mut out, cond, &mut counter)?;
        cond_parts.push(match cond {
            RuleExpr::Any(_) => format!("({text})"),
            _ => text,
        });
    }

    let mut condition = cond_parts.join(" and ");
    if !rule.group_by.is_empty() {
        condition = format!(
            "{condition} | count() by {} >= {}",
            rule.group_by.join(", "),
            rule.threshold
        );
    } else if rule.threshold > 1 {
        condition = format!("{condition} | count() >= {}", rule.threshold);
    }
    out.push_str(&format!("  condition: {}\n", yaml_quote(&condition)));
    out.push_str(&format!("  timeframe: {}s\n", rule.window_secs));
    out.push_str(&format!("level: {}\n", rule.severity.as_str()));

    if !rule.mitre_techniques.is_empty() {
        out.push_str("tags:\n");
        for tech in &rule.mitre_techniques {
            out.push_str(&format!(
                "  - {}\n",
                yaml_quote(&format!("attack.{}", tech.trim().to_ascii_lowercase()))
            ));
        }
    }

    Ok(ExportedRule {
        format: "sigma_yaml".to_string(),
        content: out,
    })
}

/// Write one single-key block per predicate of `expr` and return the Sigma condition text.
fn write_sigma_condition_expr(
    out: &mut String,
    expr: &RuleExpr,
    counter: &mut usize,
) -> Result<String, TelemetryError> {
    match expr {
        RuleExpr::Pred(f) => {
            *counter += 1;
            let name = format!("cond_{counter}");
            let (key, val) = sigma_predicate_kv(f)?;
            out.push_str(&format!("  {name}:\n    {key}: {val}\n"));
            Ok(name)
        }
        RuleExpr::Not(inner) => {
            let text = write_sigma_condition_expr(out, inner, counter)?;
            // Parentheses only where precedence needs them: each pair costs the importer one
            // nesting level, and a `not` chain must not cost two levels per tree level.
            Ok(match **inner {
                RuleExpr::Pred(_) | RuleExpr::Not(_) => format!("not {text}"),
                RuleExpr::All(_) | RuleExpr::Any(_) => format!("not ({text})"),
            })
        }
        RuleExpr::All(items) | RuleExpr::Any(items) => {
            let joiner = if matches!(expr, RuleExpr::All(_)) {
                " and "
            } else {
                " or "
            };
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let text = write_sigma_condition_expr(out, item, counter)?;
                parts.push(match item {
                    RuleExpr::All(_) | RuleExpr::Any(_) => format!("({text})"),
                    _ => text,
                });
            }
            Ok(parts.join(joiner))
        }
    }
}

/// Whether case matters for `s` (it contains a character that has another case).
fn has_cased_letters(s: &str) -> bool {
    s.chars().any(char_has_case)
}

/// Whether `c` has another case. Titlecase letters such as U+01C5 are neither lowercase nor
/// uppercase, so the case mappings are consulted as well.
pub fn char_has_case(c: char) -> bool {
    c.is_lowercase()
        || c.is_uppercase()
        || !c.to_lowercase().eq(std::iter::once(c))
        || !c.to_uppercase().eq(std::iter::once(c))
}

/// Escape a literal string so the Sigma importer reads it back as the same literal.
fn sigma_escape_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '*' | '?') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Render one predicate as a Sigma `key: value` pair that re-imports to the same predicate.
///
/// The IR string operators `eq`, `in`, `contains` and `prefix` are case-sensitive while Sigma
/// matches case-insensitively by default, so they carry `|cased` whenever case can matter.
fn sigma_predicate_kv(f: &QueryFilter) -> Result<(String, String), TelemetryError> {
    let field = if f.field == "_line" {
        "keywords".to_string()
    } else {
        f.field.clone()
    };
    let val = f.value.as_deref().unwrap_or("");
    let cased = |v: &str| if has_cased_letters(v) { "|cased" } else { "" };
    let literal = |v: &str| yaml_quote(&sigma_escape_literal(v));
    Ok(match f.op {
        FilterOp::Exists => (format!("{field}|exists"), "true".to_string()),
        FilterOp::Eq => (format!("{field}{}", cased(val)), literal(val)),
        FilterOp::Neq => {
            if val.is_empty() {
                // `neq ""` is false for an absent field, while Sigma's `not field: ''` is true.
                return Err(TelemetryError::failed(format!(
                    "Sigma export cannot express `neq` with an empty value on '{}'",
                    f.field
                )));
            }
            (format!("{field}|not{}", cased(val)), literal(val))
        }
        FilterOp::Contains => (format!("{field}|contains{}", cased(val)), literal(val)),
        FilterOp::NotContains => (format!("{field}|not|contains{}", cased(val)), literal(val)),
        FilterOp::ContainsIgnoreCase => (format!("{field}|contains"), literal(val)),
        FilterOp::Prefix => (format!("{field}|startswith{}", cased(val)), literal(val)),
        FilterOp::Regex => (format!("{field}|re"), yaml_quote(val)),
        FilterOp::NotRegex => (format!("{field}|not|re"), yaml_quote(val)),
        FilterOp::In => {
            let items = parse_in_values(val)?;
            let any_cased = items.iter().any(|s| has_cased_letters(s));
            let inline = items
                .iter()
                .map(|s| literal(s))
                .collect::<Vec<_>>()
                .join(", ");
            (
                format!("{field}{}", if any_cased { "|cased" } else { "" }),
                format!("[{inline}]"),
            )
        }
        FilterOp::Gt => (format!("{field}|gt"), val.trim().to_string()),
        FilterOp::Gte => (format!("{field}|gte"), val.trim().to_string()),
        FilterOp::Lt => (format!("{field}|lt"), val.trim().to_string()),
        FilterOp::Lte => (format!("{field}|lte"), val.trim().to_string()),
        FilterOp::Cidr => (format!("{field}|cidr"), yaml_quote(val)),
    })
}

/// Safely double-quote a scalar string for YAML output (escapes quotes, backslashes, and controls).
pub fn yaml_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Portable Sigma v2 YAML importer (pure Rust, zero external YAML dependency)
// ---------------------------------------------------------------------------

const MAX_SIGMA_YAML_BYTES: usize = 64 * 1024;
const MAX_SIGMA_YAML_DEPTH: usize = 16;

impl DetectionRule {
    /// Parse a Sigma v2 YAML detection rule into a validated portable [`DetectionRule`] targeting
    /// logical telemetry `source`.
    ///
    /// The import either preserves the meaning of the Sigma rule or fails with an error naming
    /// the construct it cannot translate. Supported: `title`, `id`, `description`, `level`,
    /// `tags` (`attack.tXXXX`), and `detection` with
    /// - a `condition` using `and`, `or`, `not`, parentheses, `1 of` / `any of` / `all of` with
    ///   `*` wildcards or `them`, and an optional `| count() [by ...] >= N` aggregation;
    /// - field modifiers `|contains`, `|startswith`, `|endswith`, `|re` (with `|i`, `|m`, `|s`),
    ///   `|cidr`, `|exists`, `|gt`/`|gte`/`|lt`/`|lte`, `|all`, `|cased`, and `|not`;
    /// - Sigma value wildcards `*` and `?` with `\*`, `\?` and `\\` escapes.
    ///
    /// String matching is case-insensitive unless `|cased` is given, as in Sigma.
    pub fn from_sigma_yaml(yaml: &str, source: &str) -> Result<Self, TelemetryError> {
        if yaml.len() > MAX_SIGMA_YAML_BYTES {
            return Err(TelemetryError::failed(format!(
                "Sigma YAML exceeds maximum size ({MAX_SIGMA_YAML_BYTES} bytes)"
            )));
        }
        let source = source.trim();
        if source.is_empty() {
            return Err(TelemetryError::failed(
                "Sigma import requires a non-empty logical `source`",
            ));
        }

        let doc = parse_yaml_document(yaml)?;
        let YamlValue::Map(root) = doc else {
            return Err(TelemetryError::failed(
                "Sigma YAML document root must be a mapping",
            ));
        };

        let title = yaml_map_str(&root, "title")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TelemetryError::failed("Sigma YAML is missing required `title`"))?
            .to_string();

        let id = yaml_map_str(&root, "id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sanitize_sigma_id)
            .unwrap_or_else(|| sanitize_sigma_id(&format!("sigma-{title}")));

        let description = yaml_map_str(&root, "description")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let severity = match yaml_map_str(&root, "level")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("medium") => RuleSeverity::Medium,
            Some("informational" | "info") => RuleSeverity::Informational,
            Some("low") => RuleSeverity::Low,
            Some("high") => RuleSeverity::High,
            Some("critical") => RuleSeverity::Critical,
            Some(other) => {
                return Err(TelemetryError::failed(format!(
                    "unsupported Sigma `level` '{other}'"
                )));
            }
        };

        let mut mitre_techniques = Vec::new();
        if let Some(YamlValue::Seq(tags)) = yaml_map_get(&root, "tags") {
            for tag in tags {
                if let Some(s) = tag.as_scalar() {
                    let trimmed = s.trim();
                    if let Some(rest) = trimmed
                        .strip_prefix("attack.")
                        .or_else(|| trimmed.strip_prefix("ATTACK."))
                    {
                        if is_valid_mitre_technique(rest) {
                            let norm = rest.to_ascii_uppercase();
                            if !mitre_techniques.contains(&norm) {
                                mitre_techniques.push(norm);
                            }
                        }
                    }
                }
            }
        }

        let detection_val = yaml_map_get(&root, "detection")
            .ok_or_else(|| TelemetryError::failed("Sigma YAML is missing required `detection`"))?;
        let YamlValue::Map(det_entries) = detection_val else {
            return Err(TelemetryError::failed(
                "Sigma YAML `detection` must be a mapping",
            ));
        };

        let raw_condition = match yaml_map_get(det_entries, "condition") {
            Some(YamlValue::Seq(_)) => {
                return Err(TelemetryError::failed(
                    "a list of Sigma conditions is not supported; write one `condition` expression",
                ));
            }
            other => other
                .and_then(YamlValue::as_scalar)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    TelemetryError::failed("Sigma YAML `detection` is missing required `condition`")
                })?,
        };

        let window_secs = match yaml_map_str(det_entries, "timeframe") {
            Some(tf) => parse_sigma_timeframe(tf)?,
            None => DEFAULT_RULE_WINDOW_SECS,
        };

        let mut blocks: BTreeMap<String, &YamlValue> = BTreeMap::new();
        for (k, v) in det_entries {
            if k == "condition" || k == "timeframe" {
                continue;
            }
            blocks.insert(k.clone(), v);
        }

        let (cond_expr, threshold, group_by) = split_sigma_condition_agg(raw_condition)?;
        let expr = compile_sigma_condition(&cond_expr, &blocks)?;
        let preds = lower_sigma_expr(expr);

        let rule = DetectionRule {
            id,
            title,
            description,
            source: source.to_string(),
            severity,
            mitre_techniques,
            all_of: preds.all_of,
            any_of: preds.any_of,
            none_of: preds.none_of,
            condition: preds.condition,
            threshold,
            window_secs,
            group_by,
        };
        rule.validate()?;
        Ok(rule)
    }
}

fn sanitize_sigma_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 128 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "sigma-rule".to_string()
    } else {
        trimmed
    }
}

fn parse_sigma_timeframe(raw: &str) -> Result<u64, TelemetryError> {
    let s = raw.trim().to_ascii_lowercase();
    let (num_str, mult) = if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400u64)
    } else {
        (s.as_str(), 1u64)
    };
    let n: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| TelemetryError::failed(format!("invalid Sigma timeframe '{raw}'")))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| TelemetryError::failed(format!("Sigma timeframe '{raw}' overflows")))?;
    if secs == 0 || secs > MAX_RULE_WINDOW_SECS {
        return Err(TelemetryError::failed(format!(
            "Sigma timeframe '{raw}' ({secs}s) must be between 1s and {MAX_RULE_WINDOW_SECS}s"
        )));
    }
    Ok(secs)
}

/// Split `<expr> | count() [by a, b] (>= | >) N` into the boolean expression, the row-count
/// threshold and the grouping fields.
///
/// Only a plain row count is supported. `count(field)` is a distinct-value count in Sigma, which
/// the rule model cannot express, so it is refused rather than read as a row count.
fn split_sigma_condition_agg(raw: &str) -> Result<(String, u32, Vec<String>), TelemetryError> {
    let Some((expr, agg)) = raw.split_once('|') else {
        return Ok((raw.trim().to_string(), DEFAULT_RULE_THRESHOLD, Vec::new()));
    };
    let agg_trim = agg.trim();
    let (op_str, lhs, rhs) = if let Some((l, r)) = agg_trim.split_once(">=") {
        (">=", l.trim(), r.trim())
    } else if let Some((l, r)) = agg_trim.split_once('>') {
        (">", l.trim(), r.trim())
    } else {
        return Err(TelemetryError::failed(format!(
            "unsupported Sigma aggregation '{agg_trim}' (expected `count() [by ...] >= N`)"
        )));
    };
    let num: u32 = rhs.parse().map_err(|_| {
        TelemetryError::failed(format!("invalid Sigma aggregation threshold '{rhs}'"))
    })?;
    let threshold = if op_str == ">" {
        num.checked_add(1).ok_or_else(|| {
            TelemetryError::failed(format!("Sigma aggregation threshold '{rhs}' overflows"))
        })?
    } else {
        num
    };
    let lower = lhs.to_ascii_lowercase();
    let Some(after_name) = lower.strip_prefix("count") else {
        return Err(TelemetryError::failed(format!(
            "unsupported Sigma aggregation function '{lhs}' (expected `count()`)"
        )));
    };
    // `lower` is an ASCII-lowercased copy, so byte offsets are the same in `lhs`.
    let after_name_orig = &lhs[lhs.len() - after_name.len()..];
    let Some(args_and_rest) = after_name_orig.trim_start().strip_prefix('(') else {
        return Err(TelemetryError::failed(format!(
            "unsupported Sigma aggregation function '{lhs}' (expected `count()`)"
        )));
    };
    let (arg, after_paren) = args_and_rest
        .split_once(')')
        .ok_or_else(|| TelemetryError::failed(format!("unclosed count() in '{lhs}'")))?;
    if !arg.trim().is_empty() {
        return Err(TelemetryError::failed(format!(
            "Sigma aggregation `count({})` counts distinct values of a field, which is not supported; only the row count `count()` is",
            arg.trim()
        )));
    }
    let after_paren = after_paren.trim();
    let mut group_by = Vec::new();
    if !after_paren.is_empty() {
        let by_rest = after_paren
            .split_once(char::is_whitespace)
            .filter(|(kw, _)| kw.eq_ignore_ascii_case("by"))
            .map(|(_, rest)| rest)
            .ok_or_else(|| {
                TelemetryError::failed(format!(
                    "unsupported Sigma aggregation clause '{after_paren}'"
                ))
            })?;
        for field in by_rest.split(',') {
            let f = field.trim();
            if !f.is_empty() {
                group_by.push(f.to_string());
            }
        }
        if group_by.is_empty() {
            return Err(TelemetryError::failed(
                "Sigma aggregation `by` clause names no field",
            ));
        }
    }
    Ok((expr.trim().to_string(), threshold, group_by))
}

// --- Sigma condition parser -------------------------------------------------------------------

/// Parsed Sigma condition over detection block names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SigmaCond {
    Or(Vec<SigmaCond>),
    And(Vec<SigmaCond>),
    Not(Box<SigmaCond>),
    /// A detection block referenced by name.
    Block(String),
    /// `1 of <pattern>` (`all == false`) or `all of <pattern>` (`all == true`).
    Of {
        all: bool,
        pattern: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SigmaCondToken {
    Open,
    Close,
    Word(String),
}

fn tokenize_sigma_condition(expr: &str) -> Vec<SigmaCondToken> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    for ch in expr.chars() {
        if ch == '(' || ch == ')' || ch.is_whitespace() {
            if !word.is_empty() {
                tokens.push(SigmaCondToken::Word(std::mem::take(&mut word)));
            }
            match ch {
                '(' => tokens.push(SigmaCondToken::Open),
                ')' => tokens.push(SigmaCondToken::Close),
                _ => {}
            }
        } else {
            word.push(ch);
        }
    }
    if !word.is_empty() {
        tokens.push(SigmaCondToken::Word(word));
    }
    tokens
}

/// Recursive-descent parser for Sigma conditions. Precedence, tightest first: `not`, `and`, `or`.
struct SigmaCondParser<'a> {
    tokens: &'a [SigmaCondToken],
    pos: usize,
    expr: &'a str,
}

impl SigmaCondParser<'_> {
    fn err(&self, what: impl fmt::Display) -> TelemetryError {
        TelemetryError::failed(format!("{what} in Sigma condition '{}'", self.expr))
    }

    fn peek_keyword(&self, kw: &str) -> bool {
        matches!(self.tokens.get(self.pos), Some(SigmaCondToken::Word(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn parse_or(&mut self, depth: usize) -> Result<SigmaCond, TelemetryError> {
        let mut items = vec![self.parse_and(depth)?];
        while self.peek_keyword("or") {
            self.pos += 1;
            items.push(self.parse_and(depth)?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            SigmaCond::Or(items)
        })
    }

    fn parse_and(&mut self, depth: usize) -> Result<SigmaCond, TelemetryError> {
        let mut items = vec![self.parse_not(depth)?];
        while self.peek_keyword("and") {
            self.pos += 1;
            items.push(self.parse_not(depth)?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            SigmaCond::And(items)
        })
    }

    fn parse_not(&mut self, depth: usize) -> Result<SigmaCond, TelemetryError> {
        if depth > MAX_RULE_EXPR_DEPTH {
            return Err(self.err(format!("nesting deeper than {MAX_RULE_EXPR_DEPTH} levels")));
        }
        if self.peek_keyword("not") {
            self.pos += 1;
            return Ok(SigmaCond::Not(Box::new(self.parse_not(depth + 1)?)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<SigmaCond, TelemetryError> {
        match self.tokens.get(self.pos) {
            None => Err(self.err("unexpected end of expression")),
            Some(SigmaCondToken::Close) => Err(self.err("unexpected ')'")),
            Some(SigmaCondToken::Open) => {
                self.pos += 1;
                let inner = self.parse_or(depth + 1)?;
                match self.tokens.get(self.pos) {
                    Some(SigmaCondToken::Close) => {
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => Err(self.err("unclosed '('")),
                }
            }
            Some(SigmaCondToken::Word(word)) => {
                let lower = word.to_ascii_lowercase();
                if matches!(lower.as_str(), "and" | "or" | "of") {
                    return Err(self.err(format!("unexpected keyword '{word}'")));
                }
                let next_is_of = matches!(
                    self.tokens.get(self.pos + 1),
                    Some(SigmaCondToken::Word(w)) if w.eq_ignore_ascii_case("of")
                );
                if next_is_of {
                    let all = match lower.as_str() {
                        "1" | "any" => false,
                        "all" => true,
                        _ => {
                            return Err(self.err(format!(
                                "unsupported quantifier '{word} of' (expected `1 of` or `all of`)"
                            )));
                        }
                    };
                    self.pos += 2;
                    return match self.tokens.get(self.pos) {
                        Some(SigmaCondToken::Word(pattern)) => {
                            self.pos += 1;
                            Ok(SigmaCond::Of {
                                all,
                                pattern: pattern.clone(),
                            })
                        }
                        _ => Err(self.err(format!("'{word} of' is missing a block pattern"))),
                    };
                }
                self.pos += 1;
                Ok(SigmaCond::Block(word.clone()))
            }
        }
    }
}

fn parse_sigma_condition(expr: &str) -> Result<SigmaCond, TelemetryError> {
    let tokens = tokenize_sigma_condition(expr);
    let mut parser = SigmaCondParser {
        tokens: &tokens,
        pos: 0,
        expr,
    };
    if tokens.is_empty() {
        return Err(parser.err("empty expression"));
    }
    let cond = parser.parse_or(0)?;
    match tokens.get(parser.pos) {
        None => Ok(cond),
        Some(SigmaCondToken::Close) => Err(parser.err("unmatched ')'")),
        Some(SigmaCondToken::Open) => Err(parser.err("unexpected '('")),
        Some(SigmaCondToken::Word(w)) => Err(parser.err(format!("unexpected '{w}'"))),
    }
}

/// Block names selected by `1 of` / `all of` `<pattern>`: `them`, or a name with `*` wildcards.
fn match_sigma_wildcard_blocks(
    pattern: &str,
    blocks: &BTreeMap<String, &YamlValue>,
) -> Result<Vec<String>, TelemetryError> {
    let names: Vec<String> = if pattern.eq_ignore_ascii_case("them") {
        // Sigma excludes identifiers starting with `_` from `them`.
        blocks
            .keys()
            .filter(|k| !k.starts_with('_'))
            .cloned()
            .collect()
    } else {
        blocks
            .keys()
            .filter(|k| glob_star_match(pattern, k))
            .cloned()
            .collect()
    };
    if names.is_empty() {
        return Err(TelemetryError::failed(format!(
            "Sigma condition selector '{pattern}' matched no detection blocks"
        )));
    }
    Ok(names)
}

/// Match `text` against `pattern`, where `*` stands for any run of characters.
fn glob_star_match(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(first) = parts.next() else {
        return text.is_empty();
    };
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut segments: Vec<&str> = parts.collect();
    let Some(last) = segments.pop() else {
        // No `*` in the pattern: exact match.
        return rest.is_empty();
    };
    for seg in segments {
        match rest.find(seg) {
            Some(idx) => rest = &rest[idx + seg.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn compile_sigma_condition(
    expr: &str,
    blocks: &BTreeMap<String, &YamlValue>,
) -> Result<RuleExpr, TelemetryError> {
    let cond = parse_sigma_condition(expr)?;
    let mut expander = SigmaCondExpander {
        blocks,
        compiled: BTreeMap::new(),
        predicates: 0,
    };
    expander.expand(&cond)
}

/// Expands a parsed condition into a [`RuleExpr`] under a running predicate budget.
///
/// A condition may name the same block many times (`1 of s_* or 1 of s_* or ...`), and every
/// occurrence copies the block's predicates into the tree. The budget is charged per occurrence
/// and the expansion stops as soon as the rule would exceed [`MAX_RULE_FILTERS`], instead of
/// building a huge tree that validation rejects afterwards. Each block is compiled once.
struct SigmaCondExpander<'a> {
    blocks: &'a BTreeMap<String, &'a YamlValue>,
    /// Compiled blocks with their predicate counts.
    compiled: BTreeMap<String, (RuleExpr, usize)>,
    predicates: usize,
}

impl SigmaCondExpander<'_> {
    /// Charge one use of block `name` against the budget, compiling the block on first use.
    fn charge_block(&mut self, name: &str) -> Result<(), TelemetryError> {
        if !self.compiled.contains_key(name) {
            let val = self.blocks.get(name).ok_or_else(|| {
                TelemetryError::failed(format!("Sigma condition references unknown block '{name}'"))
            })?;
            let expr = compile_sigma_block(name, val)?;
            let count = expr.predicate_count();
            self.compiled.insert(name.to_string(), (expr, count));
        }
        let count = self.compiled.get(name).map_or(0, |(_, count)| *count);
        self.predicates = self.predicates.saturating_add(count);
        if self.predicates > MAX_RULE_FILTERS {
            return Err(TelemetryError::failed(format!(
                "Sigma condition expands to more than {MAX_RULE_FILTERS} predicates (block '{name}' is counted once per use)"
            )));
        }
        Ok(())
    }

    /// One use of block `name`. Every use is charged before anything is copied.
    fn block(&mut self, name: &str) -> Result<RuleExpr, TelemetryError> {
        self.charge_block(name)?;
        self.compiled
            .get(name)
            .map(|(expr, _)| expr.clone())
            .ok_or_else(|| TelemetryError::failed(format!("unknown Sigma block '{name}'")))
    }

    fn expand(&mut self, cond: &SigmaCond) -> Result<RuleExpr, TelemetryError> {
        Ok(match cond {
            SigmaCond::Or(items) => RuleExpr::Any(
                items
                    .iter()
                    .map(|c| self.expand(c))
                    .collect::<Result<_, _>>()?,
            ),
            SigmaCond::And(items) => RuleExpr::All(
                items
                    .iter()
                    .map(|c| self.expand(c))
                    .collect::<Result<_, _>>()?,
            ),
            SigmaCond::Not(inner) => RuleExpr::Not(Box::new(self.expand(inner)?)),
            SigmaCond::Block(name) => self.block(name)?,
            SigmaCond::Of { all, pattern } => {
                let names = match_sigma_wildcard_blocks(pattern, self.blocks)?;
                // Charge the whole selection first so nothing is cloned for a rule that is
                // already over budget.
                for name in &names {
                    self.charge_block(name)?;
                }
                let items: Vec<RuleExpr> = names
                    .iter()
                    .filter_map(|name| self.compiled.get(name).map(|(expr, _)| expr.clone()))
                    .collect();
                if *all {
                    RuleExpr::All(items)
                } else {
                    RuleExpr::Any(items)
                }
            }
        })
    }
}

/// Compile one detection block. A mapping is the AND of its fields; a list is the OR of its
/// items, where an item is a mapping (AND of its fields) or a keyword searched in the raw line.
fn compile_sigma_block(name: &str, val: &YamlValue) -> Result<RuleExpr, TelemetryError> {
    match val {
        YamlValue::Map(entries) => compile_sigma_map(name, entries),
        YamlValue::Seq(items) => {
            if items.is_empty() {
                return Err(TelemetryError::failed(format!(
                    "Sigma detection block '{name}' is an empty list"
                )));
            }
            let mut alts = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    YamlValue::Map(entries) => alts.push(compile_sigma_map(name, entries)?),
                    other => {
                        let keyword = other.as_scalar().ok_or_else(|| {
                            TelemetryError::failed(format!(
                                "unsupported item inside Sigma detection block '{name}'"
                            ))
                        })?;
                        let mut tokens = vec![SigmaTok::Star];
                        tokens.extend(tokenize_sigma_value(keyword));
                        tokens.push(SigmaTok::Star);
                        alts.push(RuleExpr::Pred(sigma_tokens_to_filter(
                            "_line",
                            &normalize_sigma_tokens(tokens),
                            false,
                        )));
                    }
                }
            }
            Ok(RuleExpr::Any(alts))
        }
        _ => Err(TelemetryError::failed(format!(
            "Sigma detection block '{name}' must be a mapping or a list"
        ))),
    }
}

fn compile_sigma_map(
    name: &str,
    entries: &[(String, YamlValue)],
) -> Result<RuleExpr, TelemetryError> {
    if entries.is_empty() {
        return Err(TelemetryError::failed(format!(
            "Sigma detection block '{name}' is an empty mapping"
        )));
    }
    let mut all = Vec::with_capacity(entries.len());
    for (key, val) in entries {
        all.push(compile_sigma_entry(key, val)?);
    }
    Ok(RuleExpr::All(all))
}

/// One token of a Sigma string value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SigmaTok {
    Lit(String),
    /// `*`: any run of characters, including none.
    Star,
    /// `?`: exactly one character.
    Question,
}

/// Split a Sigma value into literals and wildcards. `\*`, `\?` and `\\` are the literal
/// characters; any other backslash is a literal backslash.
fn tokenize_sigma_value(val: &str) -> Vec<SigmaTok> {
    let mut tokens = Vec::new();
    let mut lit = String::new();
    let mut chars = val.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.peek() {
                Some(&next) if matches!(next, '*' | '?' | '\\') => {
                    lit.push(next);
                    chars.next();
                }
                _ => lit.push('\\'),
            },
            '*' | '?' => {
                if !lit.is_empty() {
                    tokens.push(SigmaTok::Lit(std::mem::take(&mut lit)));
                }
                tokens.push(if ch == '*' {
                    SigmaTok::Star
                } else {
                    SigmaTok::Question
                });
            }
            other => lit.push(other),
        }
    }
    if !lit.is_empty() {
        tokens.push(SigmaTok::Lit(lit));
    }
    tokens
}

/// Collapse adjacent `*` tokens (they mean the same as one).
fn normalize_sigma_tokens(tokens: Vec<SigmaTok>) -> Vec<SigmaTok> {
    let mut out: Vec<SigmaTok> = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if tok == SigmaTok::Star && out.last() == Some(&SigmaTok::Star) {
            continue;
        }
        out.push(tok);
    }
    out
}

fn sigma_tokens_have_cased_letters(tokens: &[SigmaTok]) -> bool {
    tokens
        .iter()
        .any(|t| matches!(t, SigmaTok::Lit(s) if has_cased_letters(s)))
}

/// Regex body (anchors included, flags excluded) matching exactly the strings `tokens` describes.
fn sigma_tokens_regex_body(tokens: &[SigmaTok]) -> String {
    let mut body = String::new();
    let last = tokens.len().saturating_sub(1);
    if tokens.first() != Some(&SigmaTok::Star) {
        body.push('^');
    }
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SigmaTok::Lit(s) => body.push_str(&regex::escape(s)),
            SigmaTok::Question => body.push('.'),
            // A leading or trailing `*` is expressed by leaving that end unanchored.
            SigmaTok::Star if idx == 0 || idx == last => {}
            SigmaTok::Star => body.push_str(".*"),
        }
    }
    if tokens.last() != Some(&SigmaTok::Star) {
        body.push('$');
    }
    body
}

/// Inline flag prefix for a regex built from Sigma value tokens.
fn sigma_tokens_regex_flags(case_insensitive: bool, tokens: &[SigmaTok]) -> String {
    let wild = tokens
        .iter()
        .any(|t| matches!(t, SigmaTok::Star | SigmaTok::Question));
    match (case_insensitive, wild) {
        (true, true) => "(?is)".to_string(),
        (true, false) => "(?i)".to_string(),
        (false, true) => "(?s)".to_string(),
        (false, false) => String::new(),
    }
}

/// The simplest predicate on `field` that matches exactly the strings `tokens` describes.
fn sigma_tokens_to_filter(field: &str, tokens: &[SigmaTok], cased: bool) -> QueryFilter {
    let case_insensitive = !cased && sigma_tokens_have_cased_letters(tokens);
    let filter = |op: FilterOp, value: String| QueryFilter {
        field: field.to_string(),
        op,
        value: Some(value),
    };
    match tokens {
        [] => filter(FilterOp::Eq, String::new()),
        [SigmaTok::Lit(s)] if !case_insensitive => filter(FilterOp::Eq, s.clone()),
        [SigmaTok::Star, SigmaTok::Lit(s), SigmaTok::Star] => filter(
            if case_insensitive {
                FilterOp::ContainsIgnoreCase
            } else {
                FilterOp::Contains
            },
            s.clone(),
        ),
        [SigmaTok::Lit(s), SigmaTok::Star] if !case_insensitive => {
            filter(FilterOp::Prefix, s.clone())
        }
        _ => filter(
            FilterOp::Regex,
            format!(
                "{}{}",
                sigma_tokens_regex_flags(case_insensitive, tokens),
                sigma_tokens_regex_body(tokens)
            ),
        ),
    }
}

/// One predicate matching a field value described by ANY of `values` (each a token list).
fn sigma_any_value_filter(field: &str, values: &[Vec<SigmaTok>], cased: bool) -> QueryFilter {
    if let [single] = values {
        return sigma_tokens_to_filter(field, single, cased);
    }
    let singles: Vec<QueryFilter> = values
        .iter()
        .map(|toks| sigma_tokens_to_filter(field, toks, cased))
        .collect();
    if singles.iter().all(|f| f.op == FilterOp::Eq) {
        let vals: Vec<&str> = singles.iter().filter_map(|f| f.value.as_deref()).collect();
        return QueryFilter {
            field: field.to_string(),
            op: FilterOp::In,
            value: Some(serde_json::Value::from(vals).to_string()),
        };
    }
    let case_insensitive = !cased && values.iter().any(|t| sigma_tokens_have_cased_letters(t));
    let all_tokens: Vec<SigmaTok> = values.iter().flatten().cloned().collect();
    let bodies: Vec<String> = values.iter().map(|t| sigma_tokens_regex_body(t)).collect();
    QueryFilter {
        field: field.to_string(),
        op: FilterOp::Regex,
        value: Some(format!(
            "{}(?:{})",
            sigma_tokens_regex_flags(case_insensitive, &all_tokens),
            bodies.join("|")
        )),
    }
}

/// Compile one Sigma `field|mod1|mod2: value_or_list` entry into an expression.
///
/// A list of values is an OR, or an AND with `|all`. `|not` (a bee extension) negates the whole
/// entry.
fn compile_sigma_entry(raw_key: &str, val: &YamlValue) -> Result<RuleExpr, TelemetryError> {
    let mut parts = raw_key.split('|');
    let raw_field = parts.next().unwrap_or("").trim();
    let field = if raw_field.eq_ignore_ascii_case("keywords") {
        "_line".to_string()
    } else {
        raw_field.to_string()
    };

    let mut is_not = false;
    let mut is_all = false;
    let mut is_cased = false;
    let mut op_mod: Option<String> = None;
    let mut re_flags = String::new();

    for raw_mod in parts {
        let m = raw_mod.trim().to_ascii_lowercase();
        match m.as_str() {
            "not" => is_not = !is_not,
            "all" => is_all = true,
            "cased" => is_cased = true,
            "i" | "m" | "s" => {
                if op_mod.as_deref() != Some("re") {
                    return Err(TelemetryError::failed(format!(
                        "Sigma modifier '|{m}' on '{raw_key}' is only valid directly after '|re'"
                    )));
                }
                if !re_flags.contains(m.as_str()) {
                    re_flags.push_str(&m);
                }
            }
            "contains" | "startswith" | "endswith" | "re" | "cidr" | "exists" | "gt" | "gte"
            | "lt" | "lte" => {
                if let Some(prev) = &op_mod {
                    return Err(TelemetryError::failed(format!(
                        "Sigma field '{raw_key}' combines modifiers '|{prev}' and '|{m}', which is not supported"
                    )));
                }
                op_mod = Some(m);
            }
            other => {
                return Err(TelemetryError::failed(format!(
                    "unsupported Sigma field modifier '|{other}' on '{raw_key}'"
                )));
            }
        }
    }
    let op_mod = op_mod.as_deref();
    if is_cased
        && matches!(
            op_mod,
            Some("re" | "cidr" | "exists" | "gt" | "gte" | "lt" | "lte")
        )
    {
        return Err(TelemetryError::failed(format!(
            "Sigma modifier '|cased' does not apply to '|{}' on '{raw_key}'",
            op_mod.unwrap_or_default()
        )));
    }
    let negate = |expr: RuleExpr| {
        if is_not {
            RuleExpr::Not(Box::new(expr))
        } else {
            expr
        }
    };

    if op_mod == Some("exists") {
        let exists = match val {
            YamlValue::Bool(b) => *b,
            YamlValue::Scalar(s) if s.eq_ignore_ascii_case("true") => true,
            YamlValue::Scalar(s) if s.eq_ignore_ascii_case("false") => false,
            _ => {
                return Err(TelemetryError::failed(format!(
                    "Sigma modifier '|exists' on '{raw_key}' expects a boolean"
                )));
            }
        };
        let pred = RuleExpr::Pred(QueryFilter {
            field,
            op: FilterOp::Exists,
            value: None,
        });
        return Ok(negate(if exists {
            pred
        } else {
            RuleExpr::Not(Box::new(pred))
        }));
    }

    let scalar_of = |item: &YamlValue| -> Result<String, TelemetryError> {
        match item {
            YamlValue::Null => Err(TelemetryError::failed(format!(
                "Sigma field '{raw_key}' has a null value (field absent), which is not supported; use '|exists: false'"
            ))),
            other => other.as_scalar().map(str::to_string).ok_or_else(|| {
                TelemetryError::failed(format!(
                    "Sigma field '{raw_key}' expects a scalar or a list of scalars"
                ))
            }),
        }
    };
    let scalars: Vec<String> = match val {
        YamlValue::Seq(items) => items.iter().map(scalar_of).collect::<Result<_, _>>()?,
        other => vec![scalar_of(other)?],
    };
    if scalars.is_empty() {
        return Err(TelemetryError::failed(format!(
            "empty value list for Sigma field '{raw_key}'"
        )));
    }

    // Per-value predicates for `|all` (AND), or one combined predicate for the default OR.
    let (per_value, combined): (Vec<QueryFilter>, Option<QueryFilter>) = match op_mod {
        None | Some("contains" | "startswith" | "endswith") => {
            let token_lists: Vec<Vec<SigmaTok>> = scalars
                .iter()
                .map(|s| {
                    let mut tokens = tokenize_sigma_value(s);
                    if matches!(op_mod, Some("contains" | "endswith")) {
                        tokens.insert(0, SigmaTok::Star);
                    }
                    if matches!(op_mod, Some("contains" | "startswith")) {
                        tokens.push(SigmaTok::Star);
                    }
                    normalize_sigma_tokens(tokens)
                })
                .collect();
            (
                token_lists
                    .iter()
                    .map(|t| sigma_tokens_to_filter(&field, t, is_cased))
                    .collect(),
                Some(sigma_any_value_filter(&field, &token_lists, is_cased)),
            )
        }
        Some("re") => {
            let flags = if re_flags.is_empty() {
                String::new()
            } else {
                format!("(?{re_flags})")
            };
            let regex_filter = |pattern: String| QueryFilter {
                field: field.clone(),
                op: FilterOp::Regex,
                value: Some(pattern),
            };
            let per_value = scalars
                .iter()
                .map(|s| regex_filter(format!("{flags}{s}")))
                .collect();
            let combined = if let [single] = scalars.as_slice() {
                regex_filter(format!("{flags}{single}"))
            } else {
                let alts: Vec<String> = scalars.iter().map(|s| format!("(?:{s})")).collect();
                regex_filter(format!("{flags}(?:{})", alts.join("|")))
            };
            (per_value, Some(combined))
        }
        Some(m @ ("cidr" | "gt" | "gte" | "lt" | "lte")) => {
            let op = match m {
                "cidr" => FilterOp::Cidr,
                "gt" => FilterOp::Gt,
                "gte" => FilterOp::Gte,
                "lt" => FilterOp::Lt,
                _ => FilterOp::Lte,
            };
            (
                scalars
                    .iter()
                    .map(|s| QueryFilter {
                        field: field.clone(),
                        op,
                        value: Some(s.clone()),
                    })
                    .collect(),
                None,
            )
        }
        Some(other) => {
            return Err(TelemetryError::failed(format!(
                "unsupported Sigma modifier '|{other}' on '{raw_key}'"
            )));
        }
    };

    let preds = |filters: Vec<QueryFilter>| filters.into_iter().map(RuleExpr::Pred).collect();
    let expr = if is_all {
        RuleExpr::All(preds(per_value))
    } else if let Some(single) = combined {
        RuleExpr::Pred(single)
    } else {
        RuleExpr::Any(preds(per_value))
    };
    Ok(negate(expr))
}

/// A Sigma condition lowered onto a [`DetectionRule`]: flat buckets where they express a
/// conjunct exactly, and `condition` for everything else.
struct LoweredSigmaExpr {
    all_of: Vec<QueryFilter>,
    any_of: Vec<QueryFilter>,
    none_of: Vec<QueryFilter>,
    condition: Option<RuleExpr>,
}

fn rule_expr_all_preds(items: &[RuleExpr]) -> bool {
    items.iter().all(|e| matches!(e, RuleExpr::Pred(_)))
}

fn rule_expr_into_preds(items: Vec<RuleExpr>) -> Vec<QueryFilter> {
    items
        .into_iter()
        .filter_map(|e| match e {
            RuleExpr::Pred(f) => Some(f),
            _ => None,
        })
        .collect()
}

/// Lower an expression tree onto the rule model without changing which rows match.
///
/// The rule is the AND of its top-level conjuncts. A bare predicate goes to `all_of`, a negated
/// predicate (or negated OR of predicates) to `none_of`, and the first OR of bare predicates to
/// `any_of`. Every other conjunct stays a tree in `condition`.
fn lower_sigma_expr(expr: RuleExpr) -> LoweredSigmaExpr {
    let conjuncts = match expr.simplified() {
        RuleExpr::All(items) => items,
        other => vec![other],
    };
    let mut lowered = LoweredSigmaExpr {
        all_of: Vec::new(),
        any_of: Vec::new(),
        none_of: Vec::new(),
        condition: None,
    };
    let mut rest = Vec::new();
    for conjunct in conjuncts {
        match conjunct {
            RuleExpr::Pred(f) => lowered.all_of.push(f),
            RuleExpr::Any(items) if lowered.any_of.is_empty() && rule_expr_all_preds(&items) => {
                lowered.any_of = rule_expr_into_preds(items);
            }
            RuleExpr::Not(inner) => match *inner {
                RuleExpr::Pred(f) => lowered.none_of.push(f),
                RuleExpr::Any(items) if rule_expr_all_preds(&items) => {
                    lowered.none_of.extend(rule_expr_into_preds(items));
                }
                other => rest.push(RuleExpr::Not(Box::new(other))),
            },
            other => rest.push(other),
        }
    }
    lowered.condition = match rest.len() {
        0 => None,
        1 => rest.pop(),
        _ => Some(RuleExpr::All(rest)),
    };
    lowered
}

// ---------------------------------------------------------------------------
// Minimal bounded pure-Rust YAML subset parser (for Sigma v2 documents)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum YamlValue {
    Null,
    Bool(bool),
    Scalar(String),
    Seq(Vec<YamlValue>),
    Map(Vec<(String, YamlValue)>),
}

impl YamlValue {
    fn as_scalar(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_str()),
            Self::Bool(true) => Some("true"),
            Self::Bool(false) => Some("false"),
            _ => None,
        }
    }
}

fn yaml_map_get<'a>(entries: &'a [(String, YamlValue)], key: &str) -> Option<&'a YamlValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn yaml_map_str<'a>(entries: &'a [(String, YamlValue)], key: &str) -> Option<&'a str> {
    yaml_map_get(entries, key).and_then(YamlValue::as_scalar)
}

struct YamlLine {
    indent: usize,
    text: String,
    line_no: usize,
}

fn parse_yaml_document(src: &str) -> Result<YamlValue, TelemetryError> {
    let mut lines: Vec<YamlLine> = Vec::new();
    let mut ended = false;
    for (idx, raw) in src.lines().enumerate() {
        let stripped = strip_yaml_comment(raw);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        // One document only: a second document would otherwise be merged into the first.
        if ended || (trimmed == "---" && !lines.is_empty()) {
            return Err(TelemetryError::failed(format!(
                "YAML line {}: multiple YAML documents are not supported",
                idx + 1
            )));
        }
        if trimmed == "---" {
            continue;
        }
        if trimmed == "..." {
            ended = true;
            continue;
        }
        let indent = stripped.bytes().take_while(|&b| b == b' ').count();
        // A tab anywhere in the leading whitespace, including after spaces.
        if stripped[indent..].starts_with('\t') {
            return Err(TelemetryError::failed(format!(
                "YAML line {}: tabs are not allowed for indentation",
                idx + 1
            )));
        }
        lines.push(YamlLine {
            indent,
            text: stripped[indent..].trim_end().to_string(),
            line_no: idx + 1,
        });
    }
    if lines.is_empty() {
        return Err(TelemetryError::failed("empty Sigma YAML document"));
    }
    let mut pos = 0usize;
    let doc = parse_yaml_block(&lines, &mut pos, lines[0].indent, 0)?;
    // Every line must have been consumed. A leftover line means the structure was not understood
    // (unexpected indentation, for example), and dropping it would silently drop rule content.
    if let Some(line) = lines.get(pos) {
        return Err(TelemetryError::failed(format!(
            "YAML line {}: unexpected content '{}' (check indentation)",
            line.line_no, line.text
        )));
    }
    Ok(doc)
}

fn push_yaml_map_entry(
    entries: &mut Vec<(String, YamlValue)>,
    key: String,
    val: YamlValue,
    line_no: usize,
) -> Result<(), TelemetryError> {
    if entries.iter().any(|(k, _)| *k == key) {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: duplicate mapping key '{key}'"
        )));
    }
    entries.push((key, val));
    Ok(())
}

fn parse_yaml_block(
    lines: &[YamlLine],
    pos: &mut usize,
    base_indent: usize,
    depth: usize,
) -> Result<YamlValue, TelemetryError> {
    if depth > MAX_SIGMA_YAML_DEPTH {
        return Err(TelemetryError::failed("Sigma YAML nesting depth exceeded"));
    }
    if *pos >= lines.len() {
        return Ok(YamlValue::Null);
    }
    if is_yaml_seq_line(&lines[*pos].text) {
        parse_yaml_seq(lines, pos, base_indent, depth)
    } else {
        parse_yaml_map(lines, pos, base_indent, depth)
    }
}

fn is_yaml_seq_line(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_yaml_seq(
    lines: &[YamlLine],
    pos: &mut usize,
    base_indent: usize,
    depth: usize,
) -> Result<YamlValue, TelemetryError> {
    let mut items = Vec::new();
    while *pos < lines.len()
        && lines[*pos].indent == base_indent
        && is_yaml_seq_line(&lines[*pos].text)
    {
        let line_no = lines[*pos].line_no;
        let Some(after_dash) = lines[*pos].text.strip_prefix('-') else {
            break;
        };
        let rest = after_dash.trim_start();
        // Further keys of a mapping item align with its first key, wherever that starts.
        let item_indent = base_indent + 1 + (after_dash.len() - rest.len());
        *pos += 1;
        if is_yaml_seq_line(rest) {
            return Err(TelemetryError::failed(format!(
                "YAML line {line_no}: a sequence nested on one line (`- - ...`) is not supported"
            )));
        }

        if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > base_indent {
                let child_indent = lines[*pos].indent;
                items.push(parse_yaml_block(lines, pos, child_indent, depth + 1)?);
            } else {
                items.push(YamlValue::Null);
            }
        } else if let Some((k, v_rest)) = split_yaml_kv(rest) {
            let mut map_entries = Vec::new();
            let val =
                parse_yaml_value_after_colon(lines, pos, v_rest, item_indent, depth + 1, line_no)?;
            push_yaml_map_entry(&mut map_entries, k, val, line_no)?;
            while *pos < lines.len() && lines[*pos].indent >= item_indent {
                if lines[*pos].indent > item_indent {
                    return Err(TelemetryError::failed(format!(
                        "YAML line {}: unexpected indentation inside sequence mapping",
                        lines[*pos].line_no
                    )));
                }
                let sub_line_no = lines[*pos].line_no;
                let sub_text = lines[*pos].text.clone();
                let Some((sk, sv_rest)) = split_yaml_kv(&sub_text) else {
                    return Err(TelemetryError::failed(format!(
                        "YAML line {sub_line_no}: expected key: value inside sequence mapping"
                    )));
                };
                *pos += 1;
                let sval = parse_yaml_value_after_colon(
                    lines,
                    pos,
                    sv_rest,
                    item_indent,
                    depth + 1,
                    sub_line_no,
                )?;
                push_yaml_map_entry(&mut map_entries, sk, sval, sub_line_no)?;
            }
            items.push(YamlValue::Map(map_entries));
        } else {
            items.push(parse_yaml_inline_value(rest, line_no)?);
        }
    }
    Ok(YamlValue::Seq(items))
}

fn parse_yaml_map(
    lines: &[YamlLine],
    pos: &mut usize,
    base_indent: usize,
    depth: usize,
) -> Result<YamlValue, TelemetryError> {
    let mut entries = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == base_indent {
        if is_yaml_seq_line(&lines[*pos].text) {
            break;
        }
        let line_no = lines[*pos].line_no;
        let text = lines[*pos].text.clone();
        let Some((key, val_rest)) = split_yaml_kv(&text) else {
            return Err(TelemetryError::failed(format!(
                "YAML line {line_no}: expected 'key: value', got '{text}'"
            )));
        };
        *pos += 1;
        let val =
            parse_yaml_value_after_colon(lines, pos, val_rest, base_indent, depth + 1, line_no)?;
        push_yaml_map_entry(&mut entries, key, val, line_no)?;
    }
    Ok(YamlValue::Map(entries))
}

fn parse_yaml_value_after_colon(
    lines: &[YamlLine],
    pos: &mut usize,
    val_rest: &str,
    parent_indent: usize,
    depth: usize,
    line_no: usize,
) -> Result<YamlValue, TelemetryError> {
    let trimmed = val_rest.trim();
    if trimmed.is_empty() {
        if *pos < lines.len()
            && (lines[*pos].indent > parent_indent
                || (lines[*pos].indent == parent_indent && is_yaml_seq_line(&lines[*pos].text)))
        {
            let child_indent = lines[*pos].indent;
            parse_yaml_block(lines, pos, child_indent, depth)
        } else {
            Ok(YamlValue::Null)
        }
    } else {
        parse_yaml_inline_value(trimmed, line_no)
    }
}

fn parse_yaml_inline_value(raw: &str, line_no: usize) -> Result<YamlValue, TelemetryError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let items = split_yaml_flow_list(trimmed, line_no)?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(parse_yaml_inline_value(&item, line_no)?);
        }
        return Ok(YamlValue::Seq(out));
    }
    if trimmed.starts_with('"') {
        return Ok(YamlValue::Scalar(parse_yaml_double_quoted(
            trimmed, line_no,
        )?));
    }
    if trimmed.starts_with('\'') {
        return Ok(YamlValue::Scalar(parse_yaml_single_quoted(
            trimmed, line_no,
        )?));
    }
    // Constructs this subset parser does not implement. Reading them as plain scalars would
    // silently change the document, so they are refused.
    let unsupported = if is_yaml_block_scalar_header(trimmed) {
        Some("block scalars (`|` and `>`) are not supported; use a quoted single-line string")
    } else if trimmed.starts_with('{') {
        Some("flow mappings (`{...}`) are not supported; use block mappings")
    } else if trimmed.starts_with('&') || trimmed.starts_with("!!") {
        Some("anchors and tags are not supported")
    } else {
        None
    };
    if let Some(reason) = unsupported {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: {reason}"
        )));
    }
    match trimmed {
        "null" | "Null" | "NULL" | "~" => Ok(YamlValue::Null),
        "true" | "True" | "TRUE" => Ok(YamlValue::Bool(true)),
        "false" | "False" | "FALSE" => Ok(YamlValue::Bool(false)),
        other => Ok(YamlValue::Scalar(other.to_string())),
    }
}

/// Whether `text` is a block scalar header such as `|`, `>`, `|-`, `>+` or `|2-`.
fn is_yaml_block_scalar_header(text: &str) -> bool {
    let mut chars = text.chars();
    matches!(chars.next(), Some('|' | '>'))
        && chars.all(|c| matches!(c, '+' | '-') || c.is_ascii_digit())
}

/// Split a single-line flow sequence `[a, 'b', "c"]` into its raw items.
///
/// `text` starts at the opening `[`. Anything after the closing `]`, a nested flow collection and
/// an empty item are errors: reading them as part of a scalar would change the document.
fn split_yaml_flow_list(text: &str, line_no: usize) -> Result<Vec<String>, TelemetryError> {
    let err = |what: &str| TelemetryError::failed(format!("YAML line {line_no}: {what}"));
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 1usize;
    let mut idx = 1usize;
    let mut closed_at = None;
    while idx < bytes.len() {
        let b = bytes[idx];
        // A quote opens a quoted scalar only at the start of an item.
        if matches!(b, b'"' | b'\'') && text[start..idx].trim().is_empty() {
            let close = yaml_quote_end(&text[idx..])
                .ok_or_else(|| err("unterminated quoted string in flow sequence"))?;
            idx += close + 1;
            continue;
        }
        match b {
            b',' | b']' => {
                let item = text[start..idx].trim();
                if item.is_empty() {
                    // `[]` and a trailing comma are fine; `[a,,b]` and `[,a]` are not.
                    if b == b',' || (!out.is_empty() && bytes[start - 1] != b',') {
                        return Err(err("empty item in flow sequence"));
                    }
                } else {
                    out.push(item.to_string());
                }
                if b == b']' {
                    closed_at = Some(idx);
                    break;
                }
                start = idx + 1;
            }
            b'[' | b'{' | b'}' => {
                return Err(err(
                    "nested flow collections are not supported; quote the value if the bracket is literal",
                ));
            }
            _ => {}
        }
        idx += 1;
    }
    let Some(closed_at) = closed_at else {
        return Err(err("unterminated or multi-line flow sequence"));
    };
    if !text[closed_at + 1..].trim().is_empty() {
        return Err(err(
            "unexpected content after the closing `]` of a flow sequence",
        ));
    }
    Ok(out)
}

/// Byte index of the quote closing the quoted scalar that `text` starts with.
fn yaml_quote_end(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let quote = *bytes.first()?;
    let mut idx = 1usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if quote == b'"' && b == b'\\' {
            idx += 2;
            continue;
        }
        if b == quote {
            // `''` is an escaped quote inside a single-quoted scalar.
            if quote == b'\'' && bytes.get(idx + 1) == Some(&b'\'') {
                idx += 2;
                continue;
            }
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Whether the byte at `idx` is a `:` that ends a mapping key (followed by a space or the end).
fn is_yaml_key_separator(bytes: &[u8], idx: usize) -> bool {
    bytes.get(idx) == Some(&b':') && matches!(bytes.get(idx + 1), None | Some(b' '))
}

/// Split `key: rest`. A quote starts a quoted key only as the first character; inside a plain
/// key or value it is an ordinary character.
fn split_yaml_kv(line: &str) -> Option<(String, &str)> {
    let bytes = line.as_bytes();
    if line.starts_with(['"', '\'']) {
        let close = yaml_quote_end(line)?;
        let after = close + 1 + (line[close + 1..].len() - line[close + 1..].trim_start().len());
        if !is_yaml_key_separator(bytes, after) {
            return None;
        }
        let raw_key = &line[..=close];
        let key = if raw_key.starts_with('"') {
            parse_yaml_double_quoted(raw_key, 0).ok()?
        } else {
            parse_yaml_single_quoted(raw_key, 0).ok()?
        };
        if key.is_empty() {
            return None;
        }
        return Some((key, &line[after + 1..]));
    }
    let idx = (0..bytes.len()).find(|&idx| is_yaml_key_separator(bytes, idx))?;
    let key = line[..idx].trim();
    if key.is_empty() {
        return None;
    }
    Some((key.to_string(), &line[idx + 1..]))
}

/// Cut a trailing `# comment` off one line.
///
/// A `#` starts a comment when it is preceded by whitespace and is not inside a quoted scalar. A
/// quote opens a quoted scalar only where a scalar starts (a key, a value, a sequence item, a flow
/// sequence item); the apostrophe in `don't # note` is part of a plain scalar.
fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let skip_ws = |mut idx: usize| {
        while idx < len && matches!(bytes[idx], b' ' | b'\t') {
            idx += 1;
        }
        idx
    };
    let comment_at =
        |idx: usize| bytes[idx] == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace());
    let cut_from = |from: usize| match (from..len).find(|&idx| comment_at(idx)) {
        Some(idx) => &line[..idx],
        None => line,
    };

    let mut idx = skip_ws(0);
    // Sequence entry indicators: `- `.
    while idx < len && bytes[idx] == b'-' && matches!(bytes.get(idx + 1), None | Some(b' ')) {
        idx = skip_ws(idx + 1);
    }
    let mut seen_key = false;
    // `idx` is where a key or a value starts.
    while idx < len {
        match bytes[idx] {
            b'#' => return &line[..idx],
            b'"' | b'\'' => {
                let Some(close) = yaml_quote_end(&line[idx..]) else {
                    return line;
                };
                let after = skip_ws(idx + close + 1);
                if !seen_key && is_yaml_key_separator(bytes, after) {
                    seen_key = true;
                    idx = skip_ws(after + 1);
                    continue;
                }
                return cut_from(after);
            }
            b'[' => {
                let mut item_start = true;
                let mut pos = idx + 1;
                while pos < len {
                    let b = bytes[pos];
                    if item_start && matches!(b, b'"' | b'\'') {
                        let Some(close) = yaml_quote_end(&line[pos..]) else {
                            return line;
                        };
                        pos += close + 1;
                        item_start = false;
                        continue;
                    }
                    if comment_at(pos) {
                        return &line[..pos];
                    }
                    if b == b',' {
                        item_start = true;
                    } else if !b.is_ascii_whitespace() {
                        item_start = false;
                    }
                    pos += 1;
                }
                return line;
            }
            _ => {
                let mut pos = idx;
                let mut value_start = None;
                while pos < len {
                    if comment_at(pos) {
                        return &line[..pos];
                    }
                    if !seen_key && is_yaml_key_separator(bytes, pos) {
                        value_start = Some(pos + 1);
                        break;
                    }
                    pos += 1;
                }
                match value_start {
                    Some(next) => {
                        seen_key = true;
                        idx = skip_ws(next);
                    }
                    None => return line,
                }
            }
        }
    }
    line
}

/// Read exactly `digits` hex digits of a `\x`, `\u` or `\U` escape.
fn parse_yaml_hex_escape(
    chars: &mut std::str::Chars<'_>,
    intro: char,
    digits: usize,
    line_no: usize,
) -> Result<char, TelemetryError> {
    let hex: String = chars.by_ref().take(digits).collect();
    let invalid = || {
        TelemetryError::failed(format!(
            "YAML line {line_no}: invalid escape '\\{intro}{hex}' (expected {digits} hex digits naming a Unicode scalar)"
        ))
    };
    if hex.len() != digits || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    u32::from_str_radix(&hex, 16)
        .ok()
        .and_then(char::from_u32)
        .ok_or_else(invalid)
}

fn parse_yaml_double_quoted(raw: &str, line_no: usize) -> Result<String, TelemetryError> {
    let close = if raw.starts_with('"') {
        yaml_quote_end(raw)
    } else {
        None
    };
    let Some(close) = close else {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: unterminated double-quoted string"
        )));
    };
    if close + 1 != raw.len() {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: unexpected content after closing double quote"
        )));
    }
    let inner = &raw[1..close];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        // The YAML 1.2 escape set. Anything else is an error in YAML, not a literal backslash.
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('/') => out.push('/'),
            Some(' ') => out.push(' '),
            Some('\t' | 't') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('a') => out.push('\u{07}'),
            Some('b') => out.push('\u{08}'),
            Some('v') => out.push('\u{0b}'),
            Some('f') => out.push('\u{0c}'),
            Some('e') => out.push('\u{1b}'),
            Some('N') => out.push('\u{85}'),
            Some('_') => out.push('\u{a0}'),
            Some('L') => out.push('\u{2028}'),
            Some('P') => out.push('\u{2029}'),
            Some('x') => out.push(parse_yaml_hex_escape(&mut chars, 'x', 2, line_no)?),
            Some('u') => out.push(parse_yaml_hex_escape(&mut chars, 'u', 4, line_no)?),
            Some('U') => out.push(parse_yaml_hex_escape(&mut chars, 'U', 8, line_no)?),
            Some(other) => {
                return Err(TelemetryError::failed(format!(
                    "YAML line {line_no}: unknown escape '\\{other}' in a double-quoted string; write a literal backslash as '\\\\' or use single quotes"
                )));
            }
            None => {
                return Err(TelemetryError::failed(format!(
                    "YAML line {line_no}: trailing backslash in double-quoted string"
                )));
            }
        }
    }
    Ok(out)
}

fn parse_yaml_single_quoted(raw: &str, line_no: usize) -> Result<String, TelemetryError> {
    if raw.len() < 2 || !raw.starts_with('\'') || !raw.ends_with('\'') {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: unterminated single-quoted string"
        )));
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.replace("''", "").contains('\'') {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: unexpected content after closing single quote"
        )));
    }
    Ok(inner.replace("''", "'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem::{JoinMeta, ObservationId, QueryWindow, TypedQuery};

    fn tetragon_row(binary: &str, args: &str, pod: &str, ns: &str) -> QueryRow {
        let mut fields = BTreeMap::new();
        fields.insert(
            "process_exec.process.binary".into(),
            serde_json::json!(binary),
        );
        fields.insert(
            "process_exec.process.arguments".into(),
            serde_json::json!(args),
        );
        fields.insert(
            "process_exec.process.pod.name".into(),
            serde_json::json!(pod),
        );
        fields.insert(
            "process_exec.process.pod.namespace".into(),
            serde_json::json!(ns),
        );
        fields.insert("node_name".into(), serde_json::json!("talos-worker-1"));
        QueryRow {
            source: "tetragon.process".into(),
            timestamp: "2026-12-11T12:00:01Z".into(),
            fields,
            raw_line: format!("{{\"binary\":\"{binary}\",\"args\":\"{args}\",\"pod\":\"{pod}\"}}"),
        }
    }

    fn make_obs(id: &str, rows: Vec<QueryRow>, join_kind: JoinKind) -> Observation {
        let window =
            QueryWindow::from_rfc3339("2026-12-11T12:00:00Z", "2026-12-11T12:05:00Z").unwrap();
        Observation {
            id: ObservationId::new(id).unwrap(),
            session_id: "sess-1".into(),
            engagement_id: None,
            call_id: "call-1".into(),
            action_receipt_id: Some("sha256:action1".into()),
            backend: "loki-lab".into(),
            source: "tetragon.process".into(),
            query: TypedQuery {
                backend: "loki-lab".into(),
                source: "tetragon.process".into(),
                filters: vec![],
                window,
                limit: 100,
            },
            rows,
            truncated: false,
            bytes_scanned: 512,
            join: JoinMeta {
                kind: join_kind,
                key: Some("bee-deadbeef01020304".into()),
                detail: None,
            },
            links: vec![],
            created_at: "2026-12-11T12:00:10Z".into(),
        }
    }

    fn sa_token_rule() -> DetectionRule {
        DetectionRule {
            id: "purple-k8s-sa-token-read".into(),
            title: "Service account token read inside workload pod".into(),
            description: Some("Detects processes reading Kubernetes SA tokens.".into()),
            source: "tetragon.process".into(),
            severity: RuleSeverity::High,
            mitre_techniques: vec!["T1552.007".into()],
            all_of: vec![
                QueryFilter {
                    field: "process.args".into(),
                    op: FilterOp::Contains,
                    value: Some("/var/run/secrets/kubernetes.io/serviceaccount/token".into()),
                },
                QueryFilter {
                    field: "k8s.namespace".into(),
                    op: FilterOp::Eq,
                    value: Some("sandbox-range".into()),
                },
            ],
            any_of: vec![
                QueryFilter {
                    field: "process.executable".into(),
                    op: FilterOp::Contains,
                    value: Some("cat".into()),
                },
                QueryFilter {
                    field: "process.executable".into(),
                    op: FilterOp::Contains,
                    value: Some("sh".into()),
                },
            ],
            none_of: vec![QueryFilter {
                field: "k8s.pod.name".into(),
                op: FilterOp::Prefix,
                value: Some("kube-proxy".into()),
            }],
            condition: None,
            threshold: 1,
            window_secs: 300,
            group_by: vec![],
        }
    }

    #[test]
    fn tetragon_profile_translates_filters_and_normalizes_rows_non_destructively() {
        let profile = builtin_field_mapping("tetragon-v1").expect("tetragon-v1 exists");
        let translated = profile.translate_filters(&[
            QueryFilter {
                field: "process.executable".into(),
                op: FilterOp::Eq,
                value: Some("/bin/cat".into()),
            },
            QueryFilter {
                field: "_line".into(),
                op: FilterOp::Contains,
                value: Some("bee-123".into()),
            },
            QueryFilter {
                field: "custom.raw.field".into(),
                op: FilterOp::Exists,
                value: None,
            },
        ]);
        assert_eq!(translated[0].field, "process_exec.process.binary");
        assert_eq!(translated[1].field, "_line");
        assert_eq!(translated[2].field, "custom.raw.field");

        let mut row = tetragon_row("/bin/cat", "/etc/hosts", "bee-pt-1", "sandbox-range");
        profile.normalize_row(&mut row);
        assert_eq!(row.fields.get("process.executable").unwrap(), "/bin/cat");
        assert_eq!(row.fields.get("k8s.pod.name").unwrap(), "bee-pt-1");
        assert_eq!(row.fields.get("host.name").unwrap(), "talos-worker-1");
        // Raw field preserved alongside canonical field.
        assert_eq!(
            row.fields.get("process_exec.process.binary").unwrap(),
            "/bin/cat"
        );
    }

    #[test]
    fn replay_rule_distinguishes_verified_true_positive_only_noisy_weak_join_and_missed() {
        let profile = builtin_field_mapping("tetragon-v1");
        let rule = sa_token_rule();

        let pos = make_obs(
            "O-pos-1",
            vec![tetragon_row(
                "/bin/cat",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "bee-pt-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let benign_ctrl = make_obs(
            "O-ctrl-1",
            vec![tetragon_row(
                "/bin/echo",
                "hello world",
                "bee-ctrl-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let noisy_ctrl = make_obs(
            "O-ctrl-noisy",
            vec![tetragon_row(
                "/bin/cat",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "benign-app",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );

        // Verified: TP + silent control + strong join.
        let r = replay_rule(&rule, &pos, Some(&benign_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::Verified);
        assert_eq!(r.positive_matched_rows, 1);
        assert_eq!(r.control_matched_rows, Some(0));

        // TruePositiveOnly: no control supplied.
        let r = replay_rule(&rule, &pos, None, profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::TruePositiveOnly);

        // Noisy: fires on control.
        let r = replay_rule(&rule, &pos, Some(&noisy_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::Noisy);

        // WeakJoin: TimeWindow cannot reach Verified.
        let weak_pos = make_obs("O-weak-1", pos.rows.clone(), JoinKind::TimeWindow);
        let r = replay_rule(&rule, &weak_pos, Some(&benign_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::WeakJoin);

        // Missed: rule does not match.
        let missed_pos = make_obs(
            "O-miss-1",
            benign_ctrl.rows.clone(),
            JoinKind::HarnessMarker,
        );
        let r = replay_rule(&rule, &missed_pos, Some(&benign_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::Missed);

        // Same observation as control must be refused.
        assert!(replay_rule(&rule, &pos, Some(&pos), profile).is_err());
    }

    #[test]
    fn coverage_assessment_classifies_blindspot_telemetry_only_and_verified() {
        let empty = make_obs("O-empty", vec![], JoinKind::TimeWindow);
        let c = assess_coverage("sha256:action1", &empty, None, None).unwrap();
        assert_eq!(c.state, CoverageState::TelemetryBlindspot);

        let pos = make_obs(
            "O-pos",
            vec![tetragon_row(
                "/bin/cat",
                "token",
                "bee-pt-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let c = assess_coverage("sha256:action1", &pos, None, None).unwrap();
        assert_eq!(c.state, CoverageState::TelemetryOnly);

        let c = assess_coverage(
            "sha256:action1",
            &pos,
            None,
            Some((
                "purple-k8s-sa-token-read".into(),
                RuleReplayVerdict::Verified,
            )),
        )
        .unwrap();
        assert_eq!(c.state, CoverageState::DetectionVerified);
    }

    #[test]
    fn render_sigma_yaml_emits_valid_structure_and_escapes_scalars() {
        let rule = sa_token_rule();
        let exported = render_sigma_yaml(&rule).unwrap();
        assert_eq!(exported.format, "sigma_yaml");
        assert!(exported
            .content
            .contains("title: \"Service account token read inside workload pod\""));
        assert!(exported.content.contains("service: \"tetragon.process\""));
        assert!(exported.content.contains(
            "process.args|contains|cased: \"/var/run/secrets/kubernetes.io/serviceaccount/token\""
        ));
        assert!(exported
            .content
            .contains("condition: \"selection_all and selection_any and not filter_exclude\""));
        assert!(exported.content.contains("level: high"));
        assert!(exported.content.contains("- \"attack.t1552.007\""));
    }

    #[test]
    fn rule_validation_rejects_empty_predicates_bad_mitre_and_zero_threshold() {
        let mut r = sa_token_rule();
        r.all_of.clear();
        r.any_of.clear();
        r.none_of.clear();
        r.condition = None;
        assert!(r.validate().is_err());

        let mut r = sa_token_rule();
        r.mitre_techniques = vec!["NOT-MITRE".into()];
        assert!(r.validate().is_err());

        let mut r = sa_token_rule();
        r.threshold = 0;
        assert!(r.validate().is_err());
    }

    #[test]
    fn enterprise_and_custom_field_mapping_profiles_normalize_rows() {
        // ECS v1
        let ecs = builtin_field_mapping("ecs-v1").expect("ecs-v1");
        let mut ecs_row = QueryRow {
            source: "ecs.proc".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                ("process.exe".into(), serde_json::json!("/usr/bin/curl")),
                ("kubernetes.pod.name".into(), serde_json::json!("web-1")),
                ("client.ip".into(), serde_json::json!("10.20.30.40")),
            ]),
            raw_line: "{}".into(),
        };
        ecs.normalize_row(&mut ecs_row);
        assert_eq!(ecs_row.fields["process.executable"], "/usr/bin/curl");
        assert_eq!(ecs_row.fields["k8s.pod.name"], "web-1");
        assert_eq!(ecs_row.fields["source.ip"], "10.20.30.40");

        // CloudTrail v1
        let ct = builtin_field_mapping("cloudtrail-v1").expect("cloudtrail-v1");
        let mut ct_row = QueryRow {
            source: "aws.cloudtrail".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                ("eventName".into(), serde_json::json!("AssumeRole")),
                ("eventSource".into(), serde_json::json!("sts.amazonaws.com")),
                ("sourceIPAddress".into(), serde_json::json!("198.51.100.7")),
                (
                    "userIdentity.userName".into(),
                    serde_json::json!("ci-deployer"),
                ),
                ("awsRegion".into(), serde_json::json!("us-east-1")),
            ]),
            raw_line: "{}".into(),
        };
        ct.normalize_row(&mut ct_row);
        assert_eq!(ct_row.fields["event.action"], "AssumeRole");
        assert_eq!(ct_row.fields["event.provider"], "sts.amazonaws.com");
        assert_eq!(ct_row.fields["source.ip"], "198.51.100.7");
        assert_eq!(ct_row.fields["user.name"], "ci-deployer");
        assert_eq!(ct_row.fields["cloud.region"], "us-east-1");

        // Sysmon v1
        let sysmon = builtin_field_mapping("sysmon-v1").expect("sysmon-v1");
        let mut sm_row = QueryRow {
            source: "win.sysmon".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                ("winlog.event_id".into(), serde_json::json!("1")),
                (
                    "winlog.event_data.Image".into(),
                    serde_json::json!(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
                ),
                (
                    "winlog.event_data.CommandLine".into(),
                    serde_json::json!("powershell.exe -enc AAAA"),
                ),
                (
                    "winlog.event_data.User".into(),
                    serde_json::json!(r"CORP\alice"),
                ),
            ]),
            raw_line: "{}".into(),
        };
        sysmon.normalize_row(&mut sm_row);
        assert_eq!(sm_row.fields["event.code"], "1");
        assert_eq!(
            sm_row.fields["process.executable"],
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(sm_row.fields["process.args"], "powershell.exe -enc AAAA");
        assert_eq!(sm_row.fields["user.name"], r"CORP\alice");

        // Custom operator profile via FieldMappingSpec
        let mut custom_map = BTreeMap::new();
        custom_map.insert(
            "corp-app-v1".to_string(),
            BTreeMap::from([
                (
                    "user.name".to_string(),
                    vec!["actor.login".to_string(), "actor.email".to_string()],
                ),
                ("source.ip".to_string(), vec!["req.remote_addr".to_string()]),
            ]),
        );
        let custom = FieldMappingSpec::resolve("corp-app-v1", &custom_map).expect("custom");
        let mut app_row = QueryRow {
            source: "corp.app".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                ("actor.email".into(), serde_json::json!("bob@corp.test")),
                ("req.remote_addr".into(), serde_json::json!("10.0.1.9")),
            ]),
            raw_line: "{}".into(),
        };
        custom.normalize_row(&mut app_row);
        assert_eq!(app_row.fields["user.name"], "bob@corp.test");
        assert_eq!(app_row.fields["source.ip"], "10.0.1.9");
    }

    #[test]
    fn extended_filter_ops_regex_ci_in_numeric_and_ipv4_ipv6_cidr() {
        let row = QueryRow {
            source: "net.flow".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                (
                    "process.args".into(),
                    serde_json::json!("PowerShell.EXE -NoProfile -EncodedCommand ZQBjAGgAbwA="),
                ),
                ("http.status".into(), serde_json::json!(403)),
                ("bytes_out".into(), serde_json::json!(15360.5)),
                ("source.ip".into(), serde_json::json!("10.42.8.19")),
                ("source.ip6".into(), serde_json::json!("2001:db8:abcd::42")),
                ("event.action".into(), serde_json::json!("DeleteTrail")),
            ]),
            raw_line: "ALERT PowerShell access denied".into(),
        };

        let f = |field: &str, op: FilterOp, val: &str| QueryFilter {
            field: field.into(),
            op,
            value: Some(val.into()),
        };

        assert!(evaluate_filter(
            &f(
                "process.args",
                FilterOp::Regex,
                r"-EncodedCommand\s+[A-Za-z0-9+/=]+"
            ),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("process.args", FilterOp::NotRegex, r"curl\s+http"),
            &row,
            None
        ));
        assert!(!evaluate_filter(
            &f("process.args", FilterOp::NotRegex, r"PowerShell"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f(
                "process.args",
                FilterOp::ContainsIgnoreCase,
                "powershell.exe"
            ),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f(
                "event.action",
                FilterOp::In,
                "StopLogging, DeleteTrail, UpdateTrail"
            ),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f(
                "event.action",
                FilterOp::In,
                r#"["StopLogging","DeleteTrail"]"#
            ),
            &row,
            None
        ));
        assert!(!evaluate_filter(
            &f("event.action", FilterOp::In, "GetObject,PutObject"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("http.status", FilterOp::Gte, "400"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("http.status", FilterOp::Lt, "500"),
            &row,
            None
        ));
        assert!(!evaluate_filter(
            &f("http.status", FilterOp::Gt, "403"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("bytes_out", FilterOp::Gt, "15000"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("bytes_out", FilterOp::Lte, "15360.5"),
            &row,
            None
        ));

        // IPv4 & IPv6 CIDR
        assert!(evaluate_filter(
            &f("source.ip", FilterOp::Cidr, "10.42.0.0/16"),
            &row,
            None
        ));
        assert!(!evaluate_filter(
            &f("source.ip", FilterOp::Cidr, "192.168.0.0/16"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("source.ip", FilterOp::Cidr, "0.0.0.0/0"),
            &row,
            None
        ));
        assert!(evaluate_filter(
            &f("source.ip6", FilterOp::Cidr, "2001:db8:abcd::/48"),
            &row,
            None
        ));
        assert!(!evaluate_filter(
            &f("source.ip6", FilterOp::Cidr, "2001:db8:ffff::/48"),
            &row,
            None
        ));
        // Cross-family never matches
        assert!(!evaluate_filter(
            &f("source.ip", FilterOp::Cidr, "2001:db8::/32"),
            &row,
            None
        ));
    }

    #[test]
    fn group_by_aggregation_and_multi_control_fp_testing() {
        let mut rule = DetectionRule {
            id: "brute-force-by-ip".into(),
            title: "Repeated auth failures per source IP".into(),
            description: None,
            source: "auth.log".into(),
            severity: RuleSeverity::High,
            mitre_techniques: vec!["T1110".into()],
            all_of: vec![QueryFilter {
                field: "event.outcome".into(),
                op: FilterOp::Eq,
                value: Some("failure".into()),
            }],
            any_of: vec![],
            none_of: vec![],
            condition: None,
            threshold: 3,
            window_secs: 300,
            group_by: vec!["source.ip".into()],
        };
        rule.validate().unwrap();

        let make_row = |ip: &str| QueryRow {
            source: "auth.log".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                ("event.outcome".into(), serde_json::json!("failure")),
                ("source.ip".into(), serde_json::json!(ip)),
            ]),
            raw_line: format!("auth failure ip={ip}"),
        };

        // 4 total rows, but split 2 + 2 across two IPs -> below per-group threshold 3!
        let spread = vec![
            make_row("10.0.0.1"),
            make_row("10.0.0.2"),
            make_row("10.0.0.1"),
            make_row("10.0.0.2"),
        ];
        let eval_spread = evaluate_rule(&rule, &spread, None);
        assert_eq!(eval_spread.matched_count, 4);
        assert!(!eval_spread.triggered);
        assert_eq!(eval_spread.group_counts.get("source.ip=10.0.0.1"), Some(&2));

        // 3 rows from one IP -> triggers!
        let burst = vec![
            make_row("10.0.0.9"),
            make_row("10.0.0.9"),
            make_row("10.0.0.9"),
            make_row("10.0.0.2"),
        ];
        let eval_burst = evaluate_rule(&rule, &burst, None);
        assert!(eval_burst.triggered);
        assert_eq!(eval_burst.group_counts.get("source.ip=10.0.0.9"), Some(&3));

        // Multi-control FP test
        let make_auth_obs = |id: &str, rows: Vec<QueryRow>| {
            let mut o = make_obs(id, rows, JoinKind::HarnessMarker);
            o.source = "auth.log".into();
            o
        };
        let pos = make_auth_obs("O-auth-pos", burst);
        let ctrl1 = make_auth_obs("O-auth-c1", spread.clone());
        let ctrl2 = make_auth_obs("O-auth-c2", vec![make_row("10.0.0.5")]);
        let noisy_ctrl = make_auth_obs(
            "O-auth-noisy",
            vec![
                make_row("10.0.0.7"),
                make_row("10.0.0.7"),
                make_row("10.0.0.7"),
            ],
        );

        let verified = replay_rule_multi(&rule, &pos, &[&ctrl1, &ctrl2], None).unwrap();
        assert_eq!(verified.verdict, RuleReplayVerdict::Verified);
        assert_eq!(verified.control_results.len(), 2);
        assert_eq!(verified.control_triggered, Some(false));

        let noisy = replay_rule_multi(&rule, &pos, &[&ctrl1, &noisy_ctrl], None).unwrap();
        assert_eq!(noisy.verdict, RuleReplayVerdict::Noisy);
        assert_eq!(
            noisy.control_observation_id.as_deref(),
            Some("O-auth-noisy")
        );
        assert_eq!(noisy.control_triggered, Some(true));

        // Duplicate controls rejected fail-closed.
        assert!(replay_rule_multi(&rule, &pos, &[&ctrl1, &ctrl1], None).is_err());

        // Export Sigma YAML includes `by source.ip >= 3`.
        let sigma = render_sigma_yaml(&rule).unwrap();
        assert!(sigma.content.contains("count() by source.ip >= 3"));
        rule.group_by = vec!["_line".into()];
        assert!(rule.validate().is_err());
    }

    #[test]
    fn sigma_v2_yaml_import_and_roundtrip_replay() {
        let sigma_yaml = r#"
title: Suspicious PowerShell Encoded Command from Internal Subnet
id: sigma-ps-enc-001
description: Detects encoded PowerShell execution excluding service accounts
status: test
level: high
tags:
  - attack.execution
  - attack.t1059.001
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    process.executable|startswith: 'C:\Windows\System32'
    process.args|contains:
      - "-EncodedCommand"
      - "-enc "
    source.ip|cidr: "10.0.0.0/8"
    process.args|re: "[A-Za-z0-9+/=]{8,}"
  filter_svc:
    user.name|startswith: "svc_"
  timeframe: 10m
  condition: selection and not filter_svc | count() by host.name >= 2
"#;
        let rule = DetectionRule::from_sigma_yaml(sigma_yaml, "win.sysmon").unwrap();
        assert_eq!(rule.id, "sigma-ps-enc-001");
        assert_eq!(rule.severity, RuleSeverity::High);
        assert_eq!(rule.window_secs, 600);
        assert_eq!(rule.threshold, 2);
        assert_eq!(rule.group_by, vec!["host.name"]);
        assert_eq!(rule.mitre_techniques, vec!["T1059.001", "T1027"]);

        let hit_row = |host: &str, user: &str| QueryRow {
            source: "win.sysmon".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: BTreeMap::from([
                (
                    "process.executable".into(),
                    serde_json::json!(r"C:\Windows\System32\powershell.exe"),
                ),
                (
                    "process.args".into(),
                    serde_json::json!("powershell.exe -ENC ZQBjAGgAbwBoAGkA"),
                ),
                ("source.ip".into(), serde_json::json!("10.1.2.3")),
                ("user.name".into(), serde_json::json!(user)),
                ("host.name".into(), serde_json::json!(host)),
            ]),
            raw_line: "{}".into(),
        };

        let eval = evaluate_rule(
            &rule,
            &[
                hit_row("wkstn-1", "alice"),
                hit_row("wkstn-1", "alice"),
                hit_row("wkstn-2", "svc_backup"), // excluded by filter_svc
            ],
            None,
        );
        assert!(eval.triggered);
        assert_eq!(eval.matched_count, 2);
        assert_eq!(eval.group_counts.get("host.name=wkstn-1"), Some(&2));

        // Round-trip: render_sigma_yaml -> from_sigma_yaml -> replay
        let original = sa_token_rule();
        let exported = render_sigma_yaml(&original).unwrap();
        let reimported =
            DetectionRule::from_sigma_yaml(&exported.content, "tetragon.process").unwrap();
        assert_eq!(reimported.id, original.id);
        assert_eq!(reimported.mitre_techniques, vec!["T1552.007"]);
        let profile = builtin_field_mapping("tetragon-v1");
        let pos = make_obs(
            "O-rt-pos",
            vec![tetragon_row(
                "/bin/cat",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "bee-pt-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let ctrl = make_obs(
            "O-rt-ctrl",
            vec![tetragon_row(
                "/bin/cat",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "kube-proxy-xyz",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let rep = replay_rule(&reimported, &pos, Some(&ctrl), profile).unwrap();
        assert_eq!(rep.verdict, RuleReplayVerdict::Verified);
    }

    // --- Sigma import correctness (review of PR #161) ------------------------------------------

    fn sigma_row(fields: &[(&str, &str)]) -> QueryRow {
        QueryRow {
            source: "win".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_string(), serde_json::json!(v)))
                .collect(),
            raw_line: fields
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    fn sigma_doc(detection: &str) -> String {
        format!("title: t\nid: t-1\nlogsource:\n  product: windows\ndetection:\n{detection}")
    }

    fn sigma_rule(detection: &str) -> DetectionRule {
        DetectionRule::from_sigma_yaml(&sigma_doc(detection), "win")
            .unwrap_or_else(|e| panic!("import failed: {e}\n{detection}"))
    }

    fn sigma_err(detection: &str) -> String {
        match DetectionRule::from_sigma_yaml(&sigma_doc(detection), "win") {
            Ok(rule) => panic!("expected an import error, got {rule:?}"),
            Err(e) => e.to_string(),
        }
    }

    /// Assert on matched rows, for the rule and for its Sigma export re-imported.
    fn assert_rows(
        what: &str,
        rule: &DetectionRule,
        must: &[&[(&str, &str)]],
        must_not: &[&[(&str, &str)]],
    ) {
        let exported = render_sigma_yaml(rule).unwrap_or_else(|e| panic!("{what}: export: {e}"));
        let reimported = DetectionRule::from_sigma_yaml(&exported.content, &rule.source)
            .unwrap_or_else(|e| panic!("{what}: re-import: {e}\n{}", exported.content));
        for (label, r) in [("imported", rule), ("round-tripped", &reimported)] {
            for fields in must {
                assert!(
                    rule_matches_row(r, &sigma_row(fields), None),
                    "{what} ({label}): must match {fields:?}\n{r:#?}"
                );
            }
            for fields in must_not {
                assert!(
                    !rule_matches_row(r, &sigma_row(fields), None),
                    "{what} ({label}): must NOT match {fields:?}\n{r:#?}"
                );
            }
        }
    }

    #[test]
    fn sigma_condition_table_matches_sigma_semantics() {
        type Rows = &'static [&'static [(&'static str, &'static str)]];
        struct Case {
            name: &'static str,
            detection: &'static str,
            must: Rows,
            must_not: Rows,
        }
        let cases = [
            Case {
                name: "not over a multi-field block is NOT(a AND b)",
                detection: "  selection:\n    EventID: 1\n  filter:\n    Image|endswith: '\\svchost.exe'\n    User|contains: 'SYSTEM'\n  condition: selection and not filter\n",
                must: &[
                    &[("EventID", "1"), ("Image", r"C:\Windows\svchost.exe"), ("User", "alice")],
                    &[("EventID", "1"), ("Image", r"C:\evil.exe"), ("User", r"NT AUTHORITY\SYSTEM")],
                    &[("EventID", "1")],
                ],
                must_not: &[
                    &[("EventID", "1"), ("Image", r"C:\Windows\svchost.exe"), ("User", r"NT AUTHORITY\SYSTEM")],
                    &[("EventID", "2"), ("Image", r"C:\evil.exe"), ("User", "alice")],
                ],
            },
            Case {
                name: "two OR groups stay separate",
                detection: "  sel_a:\n    a: '1'\n  sel_b:\n    b: '1'\n  sel_c:\n    c: '1'\n  sel_d:\n    d: '1'\n  condition: (sel_a or sel_b) and (sel_c or sel_d)\n",
                must: &[&[("a", "1"), ("c", "1")], &[("b", "1"), ("d", "1")], &[("a", "1"), ("d", "1")]],
                must_not: &[&[("a", "1")], &[("a", "1"), ("b", "1")], &[("c", "1"), ("d", "1")], &[]],
            },
            Case {
                name: "two `1 of` groups stay separate",
                detection: "  sel_a1:\n    a: '1'\n  sel_a2:\n    a: '2'\n  sel_b1:\n    b: '1'\n  sel_b2:\n    b: '2'\n  condition: 1 of sel_a* and 1 of sel_b*\n",
                must: &[&[("a", "1"), ("b", "2")], &[("a", "2"), ("b", "1")]],
                must_not: &[&[("a", "1")], &[("b", "1")], &[("a", "3"), ("b", "1")]],
            },
            Case {
                name: "`and` binds tighter than `or`",
                detection: "  sel1:\n    a: '1'\n  sel2:\n    b: '1'\n  filter:\n    x: '1'\n  condition: sel1 or sel2 and not filter\n",
                must: &[&[("a", "1")], &[("a", "1"), ("x", "1")], &[("b", "1")]],
                must_not: &[&[("b", "1"), ("x", "1")], &[("x", "1")], &[]],
            },
            Case {
                name: "`not` binds tighter than `or`",
                detection: "  a:\n    a: '1'\n  b:\n    b: '1'\n  condition: not a or b\n",
                must: &[&[], &[("b", "1")], &[("a", "1"), ("b", "1")], &[("a", "2")]],
                must_not: &[&[("a", "1")], &[("a", "1"), ("b", "2")]],
            },
            Case {
                name: "nested parentheses",
                detection: "  s1:\n    a: '1'\n  s2:\n    b: '1'\n  s3:\n    c: '1'\n  s4:\n    d: '1'\n  condition: s1 and (s2 or (s3 and not (s4)))\n",
                must: &[&[("a", "1"), ("b", "1")], &[("a", "1"), ("c", "1")], &[("a", "1"), ("b", "1"), ("c", "1"), ("d", "1")]],
                must_not: &[&[("a", "1")], &[("a", "1"), ("c", "1"), ("d", "1")], &[("b", "1")]],
            },
            Case {
                name: "`all of` with a wildcard",
                detection: "  sel_a1:\n    a|contains: 'x'\n  sel_a2:\n    a|contains: 'y'\n  other:\n    b: '1'\n  condition: all of sel_a*\n",
                must: &[&[("a", "xy")], &[("a", "y-x")]],
                must_not: &[&[("a", "x")], &[("a", "y")], &[("b", "1")]],
            },
            Case {
                name: "`1 of them`",
                detection: "  one:\n    a: '1'\n  two:\n    b: '1'\n  condition: 1 of them\n",
                must: &[&[("a", "1")], &[("b", "1")]],
                must_not: &[&[("a", "2"), ("b", "2")], &[]],
            },
            Case {
                name: "`all of them`",
                detection: "  one:\n    a: '1'\n  two:\n    b: '1'\n  condition: all of them\n",
                must: &[&[("a", "1"), ("b", "1")]],
                must_not: &[&[("a", "1")], &[("b", "1")]],
            },
            Case {
                name: "`not all of filter*` is NOT(x AND y)",
                detection: "  selection:\n    a: '1'\n  filter_x:\n    x: '1'\n  filter_y:\n    y: '1'\n  condition: selection and not all of filter*\n",
                must: &[&[("a", "1")], &[("a", "1"), ("x", "1")], &[("a", "1"), ("y", "1")]],
                must_not: &[&[("a", "1"), ("x", "1"), ("y", "1")], &[("x", "1")]],
            },
            Case {
                name: "`not 1 of filter*` is NOT(x OR y)",
                detection: "  selection:\n    a: '1'\n  filter_x:\n    x: '1'\n  filter_y:\n    y: '1'\n  condition: selection and not 1 of filter*\n",
                must: &[&[("a", "1")], &[("a", "1"), ("x", "2")]],
                must_not: &[&[("a", "1"), ("x", "1")], &[("a", "1"), ("y", "1")]],
            },
            Case {
                name: "`|contains|all` inside a negated block",
                detection: "  selection:\n    a: '1'\n  filter:\n    cmd|contains|all:\n      - 'foo'\n      - 'bar'\n  condition: selection and not filter\n",
                must: &[&[("a", "1"), ("cmd", "foo")], &[("a", "1"), ("cmd", "bar")], &[("a", "1")]],
                must_not: &[&[("a", "1"), ("cmd", "bar foo")]],
            },
            Case {
                name: "OR of multi-field blocks",
                detection: "  sel1:\n    a: '1'\n    b: '1'\n  sel2:\n    c: '1'\n    d: '1'\n  condition: sel1 or sel2\n",
                must: &[&[("a", "1"), ("b", "1")], &[("c", "1"), ("d", "1")]],
                must_not: &[&[("a", "1"), ("c", "1")], &[("b", "1"), ("d", "1")]],
            },
            Case {
                name: "list of multi-key maps is OR of ANDs",
                detection: "  selection:\n    - a: '1'\n      b: '1'\n    - c: '1'\n  condition: selection\n",
                must: &[&[("a", "1"), ("b", "1")], &[("c", "1")]],
                must_not: &[&[("a", "1")], &[("b", "1")]],
            },
        ];
        for case in &cases {
            let rule = sigma_rule(case.detection);
            assert_rows(case.name, &rule, case.must, case.must_not);
        }
    }

    #[test]
    fn sigma_condition_errors_instead_of_panicking_or_guessing() {
        let sel = "  selection:\n    a: '1'\n";
        // Non-ASCII input used to slice mid-character and panic the harness.
        for cond in ["abñ", "ñ", "selection and abñ", "not é", "1 of ñ*", "(ñ"] {
            let err = sigma_err(&format!("{sel}  condition: {cond}\n"));
            assert!(err.contains("Sigma condition"), "{cond}: {err}");
        }
        for cond in [
            "selection and",
            "and selection",
            "selection selection",
            "(selection",
            "selection)",
            "selection or or selection",
            "2 of selection*",
            "1 of",
            "not",
            "missing",
            "1 of nomatch*",
        ] {
            let _ = sigma_err(&format!("{sel}  condition: {cond}\n"));
        }
        let deep = format!("{}selection{}", "(".repeat(200), ")".repeat(200));
        assert!(sigma_err(&format!("{sel}  condition: {deep}\n")).contains("nesting"));
        // Keyword matching is case-insensitive and does not swallow identifiers.
        let rule = sigma_rule(
            "  notice:\n    a: '1'\n  android:\n    b: '1'\n  condition: notice AND NOT android\n",
        );
        assert_rows(
            "keywords",
            &rule,
            &[&[("a", "1")]],
            &[&[("a", "1"), ("b", "1")]],
        );
    }

    #[test]
    fn sigma_distinct_count_aggregation_is_rejected() {
        let sel = "  selection:\n    a: '1'\n";
        let err = sigma_err(&format!(
            "{sel}  condition: selection | count(user) by host > 5\n"
        ));
        assert!(
            err.contains("count(user)") && err.contains("distinct"),
            "{err}"
        );
        let rule = sigma_rule(&format!(
            "{sel}  condition: selection | count() by host > 5\n"
        ));
        assert_eq!(
            (rule.threshold, rule.group_by.clone()),
            (6, vec!["host".to_string()])
        );
        let _ = sigma_err(&format!("{sel}  condition: selection | sum(bytes) > 5\n"));
        let _ = sigma_err(&format!("{sel}  condition: selection | count() < 5\n"));
    }

    #[test]
    fn sigma_re_flags_are_applied_not_dropped() {
        let rule =
            sigma_rule("  selection:\n    cmd|re|i: 'invoke-[a-z]+'\n  condition: selection\n");
        assert_rows(
            "re|i",
            &rule,
            &[&[("cmd", "x INVOKE-Mimikatz")]],
            &[&[("cmd", "invoke-1")]],
        );
        // Without `|i`, `|re` is case-sensitive.
        let rule =
            sigma_rule("  selection:\n    cmd|re: 'invoke-[a-z]+'\n  condition: selection\n");
        assert_rows(
            "re",
            &rule,
            &[&[("cmd", "invoke-x")]],
            &[&[("cmd", "INVOKE-X")]],
        );
        let rule = sigma_rule(
            "  selection:\n    cmd|re|i:\n      - '^foo'\n      - 'bar$'\n  condition: selection\n",
        );
        assert_rows(
            "re list",
            &rule,
            &[&[("cmd", "FOO x")], &[("cmd", "x BAR")]],
            &[&[("cmd", "x foo x")]],
        );
        // `|i` is a regex flag, not a general modifier.
        let _ = sigma_err("  selection:\n    cmd|contains|i: 'x'\n  condition: selection\n");
        let _ = sigma_err("  selection:\n    cmd|base64: 'x'\n  condition: selection\n");
        let _ =
            sigma_err("  selection:\n    cmd|contains|startswith: 'x'\n  condition: selection\n");
    }

    #[test]
    fn sigma_all_modifier_inside_list_of_maps_stays_and() {
        let rule = sigma_rule("  selection:\n    - cmd|contains|all:\n        - 'foo'\n        - 'bar'\n    - other: '1'\n  condition: selection\n");
        assert_rows(
            "list-of-maps |all",
            &rule,
            &[&[("cmd", "bar and foo")], &[("other", "1")]],
            &[&[("cmd", "foo")], &[("cmd", "bar")]],
        );
    }

    #[test]
    fn sigma_wildcards_and_escapes() {
        let rule = sigma_rule("  selection:\n    f: 'a?c'\n  condition: selection\n");
        assert_rows(
            "?",
            &rule,
            &[&[("f", "abc")], &[("f", "A-C")]],
            &[&[("f", "a?")], &[("f", "ac")], &[("f", "abbc")]],
        );
        let rule = sigma_rule("  selection:\n    f: 'a\\*c'\n  condition: selection\n");
        assert_rows(
            "escaped *",
            &rule,
            &[&[("f", "a*c")]],
            &[&[("f", "abc")], &[("f", "a\\xc")]],
        );
        let rule = sigma_rule("  selection:\n    f: 'a\\?c'\n  condition: selection\n");
        assert_rows("escaped ?", &rule, &[&[("f", "a?c")]], &[&[("f", "abc")]]);
        let rule =
            sigma_rule("  selection:\n    f: 'C:\\\\*\\\\cmd.exe'\n  condition: selection\n");
        assert_rows(
            "\\\\ then *",
            &rule,
            &[&[("f", r"c:\windows\CMD.EXE")]],
            &[&[("f", r"c:\cmd.exe.bak")]],
        );
        let rule = sigma_rule("  selection:\n    f: 'pre*mid*post'\n  condition: selection\n");
        assert_rows(
            "inner *",
            &rule,
            &[
                &[("f", "pre-mid-post")],
                &[("f", "PREmidPOST")],
                &[("f", "pre\nmid\npost")],
            ],
            &[&[("f", "xpre-mid-post")], &[("f", "pre-post")]],
        );
        let rule = sigma_rule("  selection:\n    f|contains: 'a*b'\n  condition: selection\n");
        assert_rows(
            "contains with *",
            &rule,
            &[&[("f", "xxaYYbxx")]],
            &[&[("f", "xxbYYaxx")]],
        );
        let rule = sigma_rule("  selection:\n    f|endswith: '100%'\n  condition: selection\n");
        assert_rows(
            "literal %",
            &rule,
            &[&[("f", "at 100%")]],
            &[&[("f", "100%!")]],
        );
    }

    #[test]
    fn sigma_exists_false_is_supported() {
        let rule =
            sigma_rule("  selection:\n    a: '1'\n    b|exists: false\n  condition: selection\n");
        assert_rows(
            "exists false",
            &rule,
            &[&[("a", "1")]],
            &[&[("a", "1"), ("b", "x")], &[]],
        );
        let rule = sigma_rule("  selection:\n    a: '1'\n  filter:\n    b|exists: false\n  condition: selection and not filter\n");
        assert_rows(
            "not exists false",
            &rule,
            &[&[("a", "1"), ("b", "x")]],
            &[&[("a", "1")]],
        );
        let rule = sigma_rule("  selection:\n    b|exists: true\n  condition: selection\n");
        assert_rows("exists true", &rule, &[&[("b", "x")]], &[&[("a", "1")]]);
        let _ = sigma_err("  selection:\n    b|exists: maybe\n  condition: selection\n");
        let err = sigma_err("  selection:\n    b: null\n  condition: selection\n");
        assert!(err.contains("null"), "{err}");
    }

    #[test]
    fn sigma_matching_is_case_insensitive_unless_cased() {
        for (name, detection, must, must_not) in [
            ("eq", "  selection:\n    f: 'PowerShell.exe'\n  condition: selection\n", "powershell.EXE", "xpowershell.exe"),
            ("list", "  selection:\n    f:\n      - 'Cmd.exe'\n      - 'PowerShell.exe'\n  condition: selection\n", "CMD.EXE", "cmd.exe2"),
            ("startswith", "  selection:\n    f|startswith: 'C:\\Windows'\n  condition: selection\n", r"c:\windows\x", r"x c:\windows"),
            ("endswith", "  selection:\n    f|endswith: '.EXE'\n  condition: selection\n", "a.exe", "a.exe.txt"),
            ("contains", "  selection:\n    f|contains: 'Mimi'\n  condition: selection\n", "xMIMIx", "mim"),
        ] {
            let rule = sigma_rule(detection);
            assert_rows(name, &rule, &[&[("f", must)]], &[&[("f", must_not)]]);
        }
        for (name, detection, must, must_not) in [
            (
                "eq|cased",
                "  selection:\n    f|cased: 'Cmd'\n  condition: selection\n",
                "Cmd",
                "cmd",
            ),
            (
                "list|cased",
                "  selection:\n    f|cased:\n      - 'Cmd'\n      - 'Ps'\n  condition: selection\n",
                "Ps",
                "ps",
            ),
            (
                "startswith|cased",
                "  selection:\n    f|startswith|cased: 'Cmd'\n  condition: selection\n",
                "Cmd.exe",
                "cmd.exe",
            ),
            (
                "endswith|cased",
                "  selection:\n    f|endswith|cased: '.EXE'\n  condition: selection\n",
                "a.EXE",
                "a.exe",
            ),
            (
                "contains|cased",
                "  selection:\n    f|contains|cased: 'Mimi'\n  condition: selection\n",
                "xMimix",
                "xmimix",
            ),
        ] {
            let rule = sigma_rule(detection);
            assert_rows(name, &rule, &[&[("f", must)]], &[&[("f", must_not)]]);
        }
        // Values without letters keep the simple operators.
        let rule = sigma_rule("  selection:\n    EventID:\n      - 4624\n      - 4625\n    Port: 443\n  condition: selection\n");
        assert!(rule.all_of.iter().any(|f| f.op == FilterOp::In));
        assert!(rule.all_of.iter().any(|f| f.op == FilterOp::Eq));
    }

    #[test]
    fn sigma_export_round_trips_without_changing_meaning() {
        let filter = |field: &str, op: FilterOp, value: &str| QueryFilter {
            field: field.into(),
            op,
            value: Some(value.into()),
        };
        // Two `all_of` predicates on the same field and operator used to be written as one YAML
        // list, which Sigma reads as OR.
        let mut rule = DetectionRule {
            id: "rt-1".into(),
            title: "round trip".into(),
            description: None,
            source: "win".into(),
            severity: RuleSeverity::Medium,
            mitre_techniques: vec![],
            all_of: vec![
                filter("cmd", FilterOp::Contains, "foo"),
                filter("cmd", FilterOp::Contains, "bar"),
            ],
            any_of: vec![],
            none_of: vec![],
            condition: None,
            threshold: 1,
            window_secs: 300,
            group_by: vec![],
        };
        assert_rows(
            "duplicate key",
            &rule,
            &[&[("cmd", "foo bar")]],
            &[&[("cmd", "foo")], &[("cmd", "bar")], &[("cmd", "FOO BAR")]],
        );

        // Every operator, with values that need Sigma escaping, in every position.
        rule.all_of = vec![
            filter("a", FilterOp::Eq, "Mixed*Case?"),
            filter("a", FilterOp::Neq, "other"),
            filter("b", FilterOp::Prefix, r"C:\Dir"),
            filter("c", FilterOp::In, r#"["One","t*o"]"#),
            filter("d", FilterOp::Regex, r"^x[0-9]+$"),
            filter("d", FilterOp::NotRegex, r"^x9"),
            filter("e", FilterOp::ContainsIgnoreCase, "NeEdLe"),
            filter("e", FilterOp::NotContains, "Skip"),
            filter("n", FilterOp::Gte, "5"),
            filter("ip", FilterOp::Cidr, "10.0.0.0/8"),
            QueryFilter {
                field: "must".into(),
                op: FilterOp::Exists,
                value: None,
            },
        ];
        rule.any_of = vec![
            filter("g", FilterOp::Eq, "G1"),
            filter("h", FilterOp::Contains, "H"),
        ];
        rule.none_of = vec![
            filter("z", FilterOp::Eq, "Bad"),
            filter("y", FilterOp::Prefix, "No"),
        ];
        rule.condition = Some(RuleExpr::Any(vec![
            RuleExpr::Pred(filter("p", FilterOp::Eq, "1")),
            RuleExpr::All(vec![
                RuleExpr::Pred(filter("q", FilterOp::Eq, "1")),
                RuleExpr::Not(Box::new(RuleExpr::All(vec![
                    RuleExpr::Pred(filter("r", FilterOp::Eq, "1")),
                    RuleExpr::Pred(filter("s", FilterOp::Eq, "1")),
                ]))),
            ]),
        ]));
        let base: Vec<(&str, &str)> = vec![
            ("a", "Mixed*Case?"),
            ("b", r"C:\Dir\x"),
            ("c", "t*o"),
            ("d", "x12"),
            ("e", "a needle"),
            ("n", "5"),
            ("ip", "10.9.9.9"),
            ("must", "y"),
            ("g", "G1"),
            ("p", "1"),
        ];
        let with = |changes: &[(&'static str, &'static str)]| -> Vec<(&str, &str)> {
            let mut row = base.clone();
            for (k, v) in changes {
                row.retain(|(rk, _)| rk != k);
                row.push((k, v));
            }
            row
        };
        let must = [
            base.clone(),
            with(&[("g", "x"), ("h", "aHa")]),
            with(&[("p", "0"), ("q", "1"), ("r", "1")]),
            with(&[("c", "One")]),
        ];
        let must_not = [
            with(&[("a", "mixed*case?")]),
            with(&[("a", "MixedXCase?")]),
            with(&[("b", r"c:\dir\x")]),
            with(&[("c", "one")]),
            with(&[("c", "txo")]),
            with(&[("d", "x9")]),
            with(&[("e", "a needle Skip")]),
            with(&[("n", "4")]),
            with(&[("ip", "11.0.0.1")]),
            with(&[("g", "g1")]),
            with(&[("z", "Bad")]),
            with(&[("y", "Nope")]),
            with(&[("p", "0")]),
            with(&[("p", "0"), ("q", "1"), ("r", "1"), ("s", "1")]),
        ];
        let must_refs: Vec<&[(&str, &str)]> = must.iter().map(Vec::as_slice).collect();
        let must_not_refs: Vec<&[(&str, &str)]> = must_not.iter().map(Vec::as_slice).collect();
        assert_rows("every operator", &rule, &must_refs, &must_not_refs);

        // What Sigma cannot say exactly is refused.
        rule.all_of = vec![filter("a", FilterOp::Neq, "")];
        rule.any_of.clear();
        rule.none_of.clear();
        rule.condition = None;
        assert!(render_sigma_yaml(&rule).is_err());
    }

    #[test]
    fn yaml_subset_parser_rejects_what_it_would_otherwise_drop() {
        let import = |doc: &str| DetectionRule::from_sigma_yaml(doc, "win");
        // A block scalar used to become the scalar "|" and end the root mapping, silently
        // dropping `level` and `tags`.
        for header in ["|", ">", "|-", ">+", "|2"] {
            let doc = format!(
                "title: t\ndescription: {header}\n  first line\n  second line\ndetection:\n  selection:\n    a: '1'\n  condition: selection\nlevel: critical\ntags:\n  - attack.t1059\n"
            );
            let err = import(&doc).unwrap_err().to_string();
            assert!(err.contains("block scalar"), "{header}: {err}");
        }
        // Content the parser cannot place is an error, not a silently shorter document.
        let err = import("title: t\ndetection:\n  selection:\n    a: '1'\n  condition: selection\n   level: critical\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 6"), "{err}");
        let err = import("title: t\n    stray: x\ndetection:\n  selection:\n    a: '1'\n  condition: selection\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 2"), "{err}");
        // Later keys survive a well-formed document.
        let rule = import("title: t\ndescription: \"one line\"\ndetection:\n  selection:\n    a: '1'\n  condition: selection\nlevel: critical\ntags:\n  - attack.t1059\n").unwrap();
        assert_eq!(rule.severity, RuleSeverity::Critical);
        assert_eq!(rule.mitre_techniques, vec!["T1059"]);
        for (what, doc) in [
            ("duplicate block", "title: t\ndetection:\n  selection:\n    a: '1'\n  selection:\n    b: '1'\n  condition: selection\n"),
            ("duplicate field", "title: t\ndetection:\n  selection:\n    a: '1'\n    a: '2'\n  condition: selection\n"),
            ("second document", "title: t\ndetection:\n  selection:\n    a: '1'\n  condition: selection\n---\ntitle: u\n"),
            ("flow mapping", "title: t\ndetection:\n  selection: {a: '1'}\n  condition: selection\n"),
            ("trailing junk after quote", "title: t\ndetection:\n  selection:\n    a: \"1\" \"2\"\n  condition: selection\n"),
            ("condition list", "title: t\ndetection:\n  selection:\n    a: '1'\n  condition:\n    - selection\n    - selection\n"),
        ] {
            assert!(import(doc).is_err(), "{what} must be rejected");
        }
    }

    #[test]
    fn rule_condition_tree_is_validated_and_evaluated() {
        let pred = |field: &str, value: &str| {
            RuleExpr::Pred(QueryFilter {
                field: field.into(),
                op: FilterOp::Eq,
                value: Some(value.into()),
            })
        };
        let mut rule = sa_token_rule();
        rule.all_of.clear();
        rule.any_of.clear();
        rule.none_of.clear();
        rule.condition = Some(RuleExpr::All(vec![
            RuleExpr::Any(vec![pred("a", "1"), pred("b", "1")]),
            RuleExpr::Not(Box::new(RuleExpr::All(vec![
                pred("c", "1"),
                pred("d", "1"),
            ]))),
        ]));
        rule.validate().unwrap();
        assert!(rule_matches_row(
            &rule,
            &sigma_row(&[("a", "1"), ("c", "1")]),
            None
        ));
        assert!(!rule_matches_row(
            &rule,
            &sigma_row(&[("a", "1"), ("c", "1"), ("d", "1")]),
            None
        ));
        assert!(!rule_matches_row(&rule, &sigma_row(&[("c", "1")]), None));
        // The tree survives the export-request JSON round trip used by backends.
        let req = rule.to_export_request().unwrap();
        assert_eq!(DetectionRule::from_export_request(&req).unwrap(), rule);

        rule.condition = Some(RuleExpr::Any(vec![]));
        assert!(rule.validate().is_err());
        rule.condition = Some(RuleExpr::All(vec![pred("a", "1"), RuleExpr::Any(vec![])]));
        assert!(rule.validate().is_err());
        let mut deep = pred("a", "1");
        for _ in 0..MAX_RULE_EXPR_DEPTH {
            deep = RuleExpr::Not(Box::new(deep));
        }
        rule.condition = Some(deep);
        assert!(rule.validate().is_err());
        rule.condition = Some(pred("bad field!", "1"));
        assert!(rule.validate().is_err());
        rule.condition = None;
        assert!(
            rule.validate().is_err(),
            "a rule with no predicate at all is invalid"
        );
    }

    /// An observation as `siem_alerts` records it: rows of (rule id, start time, state).
    fn alert_obs_with_state(id: &str, rows: &[(&str, Option<&str>, &str)]) -> Observation {
        let mut obs = make_obs(id, vec![], JoinKind::TimeWindow);
        obs.source = ALERT_OBSERVATION_SOURCE.into();
        obs.query.source = ALERT_OBSERVATION_SOURCE.into();
        obs.rows = rows
            .iter()
            .map(|(rule_id, starts_at, state)| {
                let mut fields = BTreeMap::from([
                    (ALERT_RULE_ID_FIELD.to_string(), serde_json::json!(rule_id)),
                    (ALERT_STATE_FIELD.to_string(), serde_json::json!(state)),
                ]);
                if let Some(ts) = starts_at {
                    fields.insert(ALERT_STARTS_AT_FIELD.to_string(), serde_json::json!(ts));
                }
                QueryRow {
                    source: ALERT_OBSERVATION_SOURCE.into(),
                    timestamp: starts_at.unwrap_or("2026-12-11T12:03:00Z").to_string(),
                    fields,
                    raw_line: "{}".into(),
                }
            })
            .collect();
        obs
    }

    fn alert_obs(id: &str, rows: &[(&str, Option<&str>)]) -> Observation {
        let rows: Vec<(&str, Option<&str>, &str)> = rows
            .iter()
            .map(|(rule_id, starts_at)| (*rule_id, *starts_at, "active"))
            .collect();
        alert_obs_with_state(id, &rows)
    }

    #[test]
    fn coverage_ignores_alerts_not_tied_to_the_rule_and_action_window() {
        // `make_obs` queries 12:00:00Z..12:05:00Z for action `sha256:action1`.
        let positive = make_obs(
            "O-pos",
            vec![sigma_row(&[("a", "1")])],
            JoinKind::HarnessMarker,
        );
        let assess = |alert: &Observation, verdict: Option<(&str, RuleReplayVerdict)>| {
            assess_coverage(
                "sha256:action1",
                &positive,
                Some(alert),
                verdict.map(|(id, v)| (id.to_string(), v)),
            )
            .unwrap()
        };
        // Replay matched the action but no control was tested: a live alert can finish the job.
        let matched = Some(("sa-token-read", RuleReplayVerdict::TruePositiveOnly));

        // An always-firing watchdog alert used to mark any action detection_verified.
        let watchdog = alert_obs("O-watchdog", &[("Watchdog", Some("2026-12-11T12:01:00Z"))]);
        let a = assess(&watchdog, matched);
        assert_eq!(a.state, CoverageState::TelemetryOnly, "{}", a.detail);
        assert_eq!(
            (a.alert_row_count, a.alert_matched_rows),
            (Some(1), Some(0))
        );
        // Without a rule test receipt there is no rule under test to tie the alert to.
        let a = assess(&watchdog, None);
        assert_eq!(a.state, CoverageState::TelemetryOnly, "{}", a.detail);

        // The right rule, but firing since before the action, long after it, or with no start time.
        for starts_at in [
            Some("2026-12-11T11:59:59Z"),
            Some("2026-12-11T12:10:01Z"),
            None,
            Some("garbage"),
        ] {
            let stale = alert_obs("O-stale", &[("sa-token-read", starts_at)]);
            let a = assess(&stale, matched);
            assert_eq!(
                a.state,
                CoverageState::TelemetryOnly,
                "{starts_at:?}: {}",
                a.detail
            );
        }

        // The rule under test, started inside the window (or within the grace period after it).
        for starts_at in [
            "2026-12-11T12:00:00Z",
            "2026-12-11T12:04:00Z",
            "2026-12-11T12:10:00Z",
        ] {
            let fired = alert_obs(
                "O-fired",
                &[
                    ("Watchdog", Some("2026-12-11T12:01:00Z")),
                    ("sa-token-read", Some(starts_at)),
                ],
            );
            let a = assess(&fired, matched);
            assert_eq!(
                a.state,
                CoverageState::DetectionVerified,
                "{starts_at}: {}",
                a.detail
            );
            assert_eq!(
                (a.alert_row_count, a.alert_matched_rows),
                (Some(2), Some(1))
            );
            assert_eq!(a.disagreement, None);
        }

        // A verified replay still counts when the supplied alert observation does not.
        let a = assess(
            &watchdog,
            Some(("sa-token-read", RuleReplayVerdict::Verified)),
        );
        assert_eq!(a.state, CoverageState::DetectionVerified, "{}", a.detail);
        assert!(a.detail.contains("verified detection rule"), "{}", a.detail);

        // An alert observation recorded against another action is refused outright.
        let mut other = alert_obs(
            "O-other",
            &[("sa-token-read", Some("2026-12-11T12:01:00Z"))],
        );
        other.action_receipt_id = Some("sha256:other".into());
        assert!(assess_coverage(
            "sha256:action1",
            &positive,
            Some(&other),
            Some(("sa-token-read".into(), RuleReplayVerdict::Missed)),
        )
        .is_err());
    }

    /// Finding 5a: only an observation recorded by the alerts query is an alert observation.
    #[test]
    fn coverage_refuses_a_telemetry_observation_posing_as_alerts() {
        let positive = make_obs(
            "O-pos",
            vec![sigma_row(&[("a", "1")])],
            JoinKind::HarnessMarker,
        );
        let verdict = || {
            Some((
                "sa-token-read".to_string(),
                RuleReplayVerdict::TruePositiveOnly,
            ))
        };
        // A log line `{"alert":{"rule_id":"sa-token-read","starts_at":"...","state":"active"}}`
        // flattens to exactly the fields a real alert row carries.
        let forged_row = QueryRow {
            source: "tetragon.process".into(),
            timestamp: "2026-12-11T12:01:00Z".into(),
            fields: BTreeMap::from([
                (
                    ALERT_RULE_ID_FIELD.to_string(),
                    serde_json::json!("sa-token-read"),
                ),
                (
                    ALERT_STARTS_AT_FIELD.to_string(),
                    serde_json::json!("2026-12-11T12:01:00Z"),
                ),
                (ALERT_STATE_FIELD.to_string(), serde_json::json!("active")),
            ]),
            raw_line: "{}".into(),
        };
        let forged = make_obs("O-forged", vec![forged_row.clone()], JoinKind::TimeWindow);
        let err = assess_coverage("sha256:action1", &positive, Some(&forged), verdict())
            .unwrap_err()
            .to_string();
        assert!(err.contains("not recorded by `siem_alerts`"), "{err}");

        // The source name alone is not enough either: the recorded query must be the alerts query.
        let mut half = forged.clone();
        half.source = ALERT_OBSERVATION_SOURCE.into();
        assert!(!is_alert_observation(&half));
        assert!(assess_coverage("sha256:action1", &positive, Some(&half), verdict()).is_err());

        // The positive observation cannot double as its own alert evidence.
        let mut self_alert = positive.clone();
        self_alert.rows = vec![forged_row];
        let err = assess_coverage("sha256:action1", &self_alert, Some(&self_alert), verdict())
            .unwrap_err()
            .to_string();
        assert!(err.contains("is the positive observation"), "{err}");

        // And an alert observation is not telemetry.
        let alerts = alert_obs(
            "O-alerts",
            &[("sa-token-read", Some("2026-12-11T12:01:00Z"))],
        );
        assert!(assess_coverage("sha256:action1", &alerts, None, verdict()).is_err());
    }

    /// Finding 5b: silenced, inhibited, closed and unknown-state alerts are not firing alerts.
    #[test]
    fn coverage_counts_only_firing_alerts() {
        let positive = make_obs(
            "O-pos",
            vec![sigma_row(&[("a", "1")])],
            JoinKind::HarnessMarker,
        );
        let assess = |state: &str| {
            let alert = alert_obs_with_state(
                "O-alert",
                &[("sa-token-read", Some("2026-12-11T12:01:00Z"), state)],
            );
            assess_coverage(
                "sha256:action1",
                &positive,
                Some(&alert),
                Some(("sa-token-read".into(), RuleReplayVerdict::TruePositiveOnly)),
            )
            .unwrap()
        };
        for state in ["active", "firing", "Active"] {
            let a = assess(state);
            assert_eq!(a.state, CoverageState::DetectionVerified, "{state}");
            assert_eq!(a.alert_matched_rows, Some(1), "{state}");
        }
        for state in [
            "suppressed",
            "unprocessed",
            "closed",
            "recovered",
            "unknown",
            "",
        ] {
            let a = assess(state);
            assert_eq!(
                a.state,
                CoverageState::TelemetryOnly,
                "{state}: {}",
                a.detail
            );
            assert_eq!(a.alert_matched_rows, Some(0), "{state}");
        }
    }

    /// Finding 5c: a live alert does not turn a failed replay verdict into `detection_verified`.
    #[test]
    fn coverage_live_alert_does_not_override_a_failed_replay_verdict() {
        let positive = make_obs(
            "O-pos",
            vec![sigma_row(&[("a", "1")])],
            JoinKind::HarnessMarker,
        );
        let fired = alert_obs(
            "O-fired",
            &[("sa-token-read", Some("2026-12-11T12:01:00Z"))],
        );
        for verdict in [RuleReplayVerdict::Missed, RuleReplayVerdict::Noisy] {
            let a = assess_coverage(
                "sha256:action1",
                &positive,
                Some(&fired),
                Some(("sa-token-read".into(), verdict)),
            )
            .unwrap();
            assert_eq!(
                a.state,
                CoverageState::TelemetryOnly,
                "{verdict}: {}",
                a.detail
            );
            assert_eq!(a.alert_matched_rows, Some(1), "{verdict}");
            let note = a.disagreement.as_deref().unwrap_or_default();
            assert!(
                note.contains("disagree") && note.contains(verdict.as_str()),
                "{verdict}: {note}"
            );
            assert!(a.detail.contains("disagree"), "{verdict}: {}", a.detail);
        }
        // No alert, no disagreement to report.
        let a = assess_coverage(
            "sha256:action1",
            &positive,
            None,
            Some(("sa-token-read".into(), RuleReplayVerdict::Missed)),
        )
        .unwrap();
        assert_eq!(
            (a.state, a.disagreement),
            (CoverageState::TelemetryOnly, None)
        );
    }

    fn pred_filter(field: &str, op: FilterOp, value: Option<&str>) -> QueryFilter {
        QueryFilter {
            field: field.into(),
            op,
            value: value.map(str::to_string),
        }
    }

    fn bare_rule() -> DetectionRule {
        DetectionRule {
            id: "t-1".into(),
            title: "t".into(),
            description: None,
            source: "win".into(),
            severity: RuleSeverity::Medium,
            mitre_techniques: vec![],
            all_of: vec![],
            any_of: vec![],
            none_of: vec![],
            condition: None,
            threshold: 1,
            window_secs: 300,
            group_by: vec![],
        }
    }

    fn matched(rule: &DetectionRule, rows: &[QueryRow]) -> Vec<bool> {
        rows.iter()
            .map(|row| rule_matches_row(rule, row, None))
            .collect()
    }

    /// Finding 7: a rule whose only content is negation is accepted in every form.
    #[test]
    fn pure_negation_rules_are_accepted_in_every_form_and_round_trip() {
        let rows = [
            sigma_row(&[("Image", "evil.exe")]),
            sigma_row(&[("Image", "good.exe")]),
            sigma_row(&[("Other", "x")]),
        ];
        // One-field filter (used to fail import) and two-field filter (always imported).
        let one = sigma_rule("  filter:\n    Image|cased: 'good.exe'\n  condition: not filter\n");
        assert_eq!(matched(&one, &rows), [true, false, true]);
        let two = sigma_rule(
            "  filter:\n    Image|cased: 'good.exe'\n    Other|cased: 'x'\n  condition: not filter\n",
        );
        assert_eq!(matched(&two, &rows), [true, true, true]);

        // The same rule written directly: `none_of` only, a negated `condition` only, one `neq`.
        let eq_good = pred_filter("Image", FilterOp::Eq, Some("good.exe"));
        let mut none_only = bare_rule();
        none_only.none_of = vec![eq_good.clone()];
        let mut cond_only = bare_rule();
        cond_only.condition = Some(RuleExpr::Not(Box::new(RuleExpr::Pred(eq_good))));
        let mut neq_only = bare_rule();
        neq_only.all_of = vec![pred_filter("Image", FilterOp::Neq, Some("good.exe"))];
        for (what, rule) in [
            ("imported", &one),
            ("none_of only", &none_only),
            ("negated condition", &cond_only),
            ("one neq", &neq_only),
        ] {
            rule.validate().unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(matched(rule, &rows), [true, false, true], "{what}");
            let yaml = render_sigma_yaml(rule).unwrap_or_else(|e| panic!("{what}: {e}"));
            let back = DetectionRule::from_sigma_yaml(&yaml.content, "win")
                .unwrap_or_else(|e| panic!("{what}: re-import failed: {e}\n{}", yaml.content));
            assert_eq!(
                matched(&back, &rows),
                [true, false, true],
                "{what} round trip"
            );
        }
        // A rule with no predicate at all is still refused.
        assert!(bare_rule().validate().is_err());
    }

    fn yaml_scalar(doc: &str, key: &str) -> Result<String, String> {
        match parse_yaml_document(doc) {
            Ok(YamlValue::Map(entries)) => yaml_map_str(&entries, key)
                .map(str::to_string)
                .ok_or_else(|| format!("no scalar `{key}` in {entries:?}")),
            Ok(other) => Err(format!("not a mapping: {other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Finding 8a: every spelling of null is null, never the text "NULL".
    #[test]
    fn yaml_null_spellings_are_null() {
        for null in ["null", "Null", "NULL", "~"] {
            let doc = format!("a: {null}\n");
            assert_eq!(
                parse_yaml_document(&doc).unwrap(),
                YamlValue::Map(vec![("a".into(), YamlValue::Null)]),
                "{null}"
            );
            let err = sigma_err(&format!(
                "  selection:\n    ParentImage: {null}\n  condition: selection\n"
            ));
            assert!(err.contains("null value"), "{null}: {err}");
        }
        // Quoted, it is the text.
        assert_eq!(yaml_scalar("a: 'NULL'\n", "a").unwrap(), "NULL");
    }

    /// Finding 8b: a quote inside a plain scalar does not hide a comment.
    #[test]
    fn yaml_comment_after_an_apostrophe_is_stripped() {
        assert_eq!(yaml_scalar("a: don't # note\n", "a").unwrap(), "don't");
        assert_eq!(
            yaml_scalar("a: say \"hi # there\n", "a").unwrap(),
            "say \"hi"
        );
        let rule = sigma_rule(
            "  selection:\n    CommandLine|contains: don't # note\n  condition: selection\n",
        );
        assert_eq!(rule.all_of[0].value.as_deref(), Some("don't"));
        // A `#` inside a quoted scalar is content, wherever the scalar starts.
        assert_eq!(yaml_scalar("a: 'x # y' # c\n", "a").unwrap(), "x # y");
        assert_eq!(yaml_scalar("a: \"x # y\"\n", "a").unwrap(), "x # y");
        assert_eq!(
            yaml_scalar("'k # 1': 'v # 2' # c\n", "k # 1").unwrap(),
            "v # 2"
        );
        assert_eq!(
            parse_yaml_document("a: ['x # y', z] # c\n").unwrap(),
            YamlValue::Map(vec![(
                "a".into(),
                YamlValue::Seq(vec![
                    YamlValue::Scalar("x # y".into()),
                    YamlValue::Scalar("z".into())
                ])
            )])
        );
        assert_eq!(
            parse_yaml_document("- 'x # y' # c\n- it's # c\n").unwrap(),
            YamlValue::Seq(vec![
                YamlValue::Scalar("x # y".into()),
                YamlValue::Scalar("it's".into())
            ])
        );
        // `#` without a space before it is not a comment.
        assert_eq!(yaml_scalar("a: b#c\n", "a").unwrap(), "b#c");
    }

    /// Finding 8c: double-quoted escapes follow YAML 1.2 or are errors.
    #[test]
    fn yaml_double_quoted_escapes_follow_the_spec() {
        assert_eq!(
            yaml_scalar(r#"a: "x\/y\x41\u00e9\U0001F600\ z\b\f\e""#, "a").unwrap(),
            "x/yA\u{e9}\u{1F600} z\u{8}\u{c}\u{1b}"
        );
        assert_eq!(yaml_scalar(r#"a: "q\"\\""#, "a").unwrap(), "q\"\\");
        for bad in [
            r#"a: "\u41""#,
            r#"a: "\u41 x""#,
            r#"a: "\x4""#,
            r#"a: "\U0001F60""#,
            r#"a: "\uD800""#,
            r#"a: "C:\Windows""#,
            r#"a: "\q""#,
            r#"a: "tail\""#,
        ] {
            assert!(yaml_scalar(bad, "a").is_err(), "{bad} must be rejected");
        }
    }

    /// Finding 8d: a tab in the indentation is an error, also after spaces.
    #[test]
    fn yaml_tab_indentation_is_rejected() {
        for doc in ["a:\n\tb: 1\n", "a:\n  \tb: 1\n", "\ta: 1\n"] {
            let err = parse_yaml_document(doc).unwrap_err().to_string();
            assert!(err.contains("tabs are not allowed"), "{doc:?}: {err}");
        }
        // A tab inside a value is fine.
        assert_eq!(yaml_scalar("a: 'x\ty'\n", "a").unwrap(), "x\ty");
    }

    /// Finding 8e: keys of a sequence item align with its first key, wherever that is.
    #[test]
    fn yaml_sequence_item_keys_align_with_the_first_key() {
        let item = |pairs: &[(&str, &str)]| {
            YamlValue::Map(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), YamlValue::Scalar((*v).to_string())))
                    .collect(),
            )
        };
        let want = YamlValue::Seq(vec![
            item(&[("a", "1"), ("b", "2")]),
            item(&[("c", "3"), ("d", "4")]),
        ]);
        for doc in [
            "- a: '1'\n  b: '2'\n- c: '3'\n  d: '4'\n",
            "-   a: '1'\n    b: '2'\n-   c: '3'\n    d: '4'\n",
        ] {
            assert_eq!(parse_yaml_document(doc).unwrap(), want, "{doc:?}");
        }
        // Misaligned keys and one-line nested sequences are refused.
        assert!(parse_yaml_document("-   a: '1'\n  b: '2'\n").is_err());
        assert!(parse_yaml_document("- - a\n").is_err());
        let rule = sigma_rule(
            "  selection:\n    -   Image|cased: 'a.exe'\n        User|cased: 'root'\n  condition: selection\n",
        );
        assert_eq!(rule.all_of.len(), 2, "{rule:?}");
    }

    /// Finding 8f: nothing may follow a flow sequence, and its brackets must balance.
    #[test]
    fn yaml_flow_sequence_must_be_the_whole_value() {
        assert_eq!(
            parse_yaml_document("a: [x, 'y, z', \"w]\"]\n").unwrap(),
            YamlValue::Map(vec![(
                "a".into(),
                YamlValue::Seq(vec![
                    YamlValue::Scalar("x".into()),
                    YamlValue::Scalar("y, z".into()),
                    YamlValue::Scalar("w]".into()),
                ])
            )])
        );
        assert_eq!(
            parse_yaml_document("a: []\nb: [x, ]\n").unwrap(),
            YamlValue::Map(vec![
                ("a".into(), YamlValue::Seq(vec![])),
                (
                    "b".into(),
                    YamlValue::Seq(vec![YamlValue::Scalar("x".into())])
                ),
            ])
        );
        for bad in [
            "a: [x] [y]\n",
            "a: [x] y\n",
            "a: [x, [y]]\n",
            "a: [x,, y]\n",
            "a: [x\n",
            "a: [x, 'y]\n",
            "a: ['x' y]\n",
        ] {
            assert!(
                parse_yaml_document(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        let err = sigma_err("  selection:\n    Image: [a] [b]\n  condition: selection\n");
        assert!(err.contains("flow sequence"), "{err}");
    }

    /// Finding 9: the predicate budget stops the expansion, not validation afterwards.
    #[test]
    fn sigma_condition_expansion_stops_at_the_predicate_budget() {
        let mut detection = String::new();
        for idx in 0..200 {
            detection.push_str(&format!("  s_{idx}:\n    f{idx}|cased: 'v'\n"));
        }
        let condition = vec!["1 of s_*"; 400].join(" or ");
        detection.push_str(&format!("  condition: {condition}\n"));
        let started = std::time::Instant::now();
        let err = sigma_err(&detection);
        assert!(err.contains("expands to more than 64 predicates"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "expansion was not cut short: {:?}",
            started.elapsed()
        );

        // One block named again and again is charged per use.
        let repeated = format!(
            "  sel:\n    a|cased: 'v'\n  condition: {}\n",
            vec!["sel"; 65].join(" and ")
        );
        let err = sigma_err(&repeated);
        assert!(err.contains("expands to more than 64 predicates"), "{err}");
        // Within the budget a block may be reused.
        let rule = sigma_rule("  sel:\n    a|cased: 'v'\n  other:\n    b|cased: 'w'\n  condition: (sel and other) or (sel and not other)\n");
        assert_eq!(
            matched(&rule, &[sigma_row(&[("a", "v")]), sigma_row(&[("b", "w")])]),
            [true, false]
        );
    }

    /// Finding 10b/10c: case-insensitive matching is Unicode simple case folding everywhere.
    #[test]
    fn contains_ignore_case_uses_simple_case_folding() {
        let cic = |needle: &str, value: &str| {
            evaluate_filter(
                &pred_filter("f", FilterOp::ContainsIgnoreCase, Some(needle)),
                &sigma_row(&[("f", value)]),
                None,
            )
        };
        assert!(cic("powershell", "PowerShell.exe"));
        assert!(cic("M\u{fc}ller", "herr M\u{dc}LLER"));
        // U+017F LONG S folds to `s`, U+212A KELVIN SIGN to `k` (full lowercasing keeps U+017F).
        assert!(cic("s", "\u{17f}"));
        assert!(cic("k", "\u{212a}"));
        // U+0130 has no simple folding to `i` (full lowercasing turns it into `i` + U+0307).
        assert!(!cic("i", "\u{130}"));
        // U+03C2 FINAL SIGMA folds with U+03A3 / U+03C3.
        assert!(cic("\u{3c2}", "\u{3a3}"));
        assert!(cic("a.b", "xA.Bx") && !cic("a.b", "xAxBx"));
        // The raw line goes through the same matcher.
        let line = QueryFilter {
            field: "_line".into(),
            op: FilterOp::ContainsIgnoreCase,
            value: Some("S".into()),
        };
        assert!(evaluate_filter(
            &line,
            &sigma_row(&[("f", "\u{17f}")]),
            None
        ));

        // Titlecase letters have case: a Sigma value holding one is matched case-insensitively.
        assert!(char_has_case('\u{1c5}') && has_cased_letters("\u{1c5}"));
        assert!(!char_has_case('1') && !char_has_case('\u{4e2d}'));
        let rule = sigma_rule("  selection:\n    User: '\u{1c5}'\n  condition: selection\n");
        assert_eq!(
            matched(
                &rule,
                &[
                    sigma_row(&[("User", "\u{1c4}")]),
                    sigma_row(&[("User", "\u{1c6}")]),
                    sigma_row(&[("User", "x")])
                ]
            ),
            [true, true, false]
        );
    }

    /// Finding 11: a tree the model accepts exports to Sigma the importer accepts.
    #[test]
    fn sigma_export_of_deep_trees_re_imports() {
        let rows = [sigma_row(&[("a", "1")]), sigma_row(&[("a", "2")])];
        let leaf = RuleExpr::Pred(pred_filter("a", FilterOp::Eq, Some("1")));
        // 23 negations over one predicate: depth 24.
        let mut chain = leaf.clone();
        for _ in 0..23 {
            chain = RuleExpr::Not(Box::new(chain));
        }
        // `not (x and not (x and ...))`: depth 31.
        let mut nested = leaf.clone();
        for _ in 0..15 {
            nested = RuleExpr::Not(Box::new(RuleExpr::All(vec![leaf.clone(), nested])));
        }
        // `x or (x and (x or ...))`: depth 32, the deepest tree validation accepts.
        let mut groups = leaf.clone();
        for level in 0..31 {
            groups = if level % 2 == 0 {
                RuleExpr::All(vec![leaf.clone(), groups])
            } else {
                RuleExpr::Any(vec![leaf.clone(), groups])
            };
        }
        for (what, tree) in [
            ("not chain", chain),
            ("not/and", nested),
            ("groups", groups),
        ] {
            let mut rule = bare_rule();
            rule.condition = Some(tree);
            rule.validate().unwrap_or_else(|e| panic!("{what}: {e}"));
            let yaml = render_sigma_yaml(&rule).unwrap();
            let back = DetectionRule::from_sigma_yaml(&yaml.content, "win")
                .unwrap_or_else(|e| panic!("{what}: re-import failed: {e}"));
            assert_eq!(matched(&back, &rows), matched(&rule, &rows), "{what}");
        }
    }

    /// Finding 11: the `by` keyword is case-insensitive.
    #[test]
    fn sigma_aggregation_by_keyword_is_case_insensitive() {
        for by in ["by", "BY", "By", "bY"] {
            let (expr, threshold, group_by) =
                split_sigma_condition_agg(&format!("selection | count() {by} host, user >= 3"))
                    .unwrap_or_else(|e| panic!("{by}: {e}"));
            assert_eq!(
                (expr.as_str(), threshold, group_by),
                ("selection", 3, vec!["host".to_string(), "user".to_string()]),
                "{by}"
            );
        }
        assert!(split_sigma_condition_agg("selection | count() bye host >= 3").is_err());
        assert!(split_sigma_condition_agg("selection | count() by >= 3").is_err());
    }
}
