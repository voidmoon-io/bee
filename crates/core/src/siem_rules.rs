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

use crate::siem::{
    ExportedRule, FilterOp, JoinKind, Observation, QueryFilter, QueryRow, RuleExportRequest,
    TelemetryError,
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

/// Backend-agnostic detection rule authored and replay-verified against telemetry observations.
///
/// Semantics on one [`QueryRow`]:
/// - Every predicate in `all_of` MUST match;
/// - If `any_of` is non-empty, AT LEAST ONE predicate in `any_of` MUST match;
/// - NO predicate in `none_of` may match.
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
        if self.all_of.is_empty() && self.any_of.is_empty() {
            return Err(TelemetryError::failed(
                "detection rule must specify at least one predicate in `all_of` or `any_of`",
            ));
        }
        let total_filters = self.all_of.len() + self.any_of.len() + self.none_of.len();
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
            let needle_lc = needle.to_lowercase();
            values.iter().any(|v| v.to_lowercase().contains(&needle_lc))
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
            (Some(a), Some(e)) => a.to_lowercase().contains(&e.to_lowercase()),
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
    true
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
    /// Telemetry observed the action with a strong join AND either a live alert fired or a
    /// candidate rule passed positive + control replay verification (`RuleReplayVerdict::Verified`).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_verdict: Option<RuleReplayVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub detail: String,
}

/// Classify purple-team coverage strictly from persisted harness evidence (never model prose).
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
    let strong_join = matches!(
        positive.join.kind,
        JoinKind::HarnessMarker | JoinKind::TargetIdentity
    );
    let verified_basis = if strong_join {
        if let Some(a) = alert.filter(|a| !a.rows.is_empty()) {
            Some(format!(
                "live alert observation '{}' ({} rows)",
                a.id,
                a.rows.len()
            ))
        } else if let Some((rid, _)) = rule_verdict
            .as_ref()
            .filter(|(_, v)| *v == RuleReplayVerdict::Verified)
        {
            Some(format!("verified detection rule '{rid}'"))
        } else {
            None
        }
    } else {
        None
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
                "observed {} rows on '{}' (join={:?}), but {gap_reason}",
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
        rule_id: rule_verdict.as_ref().map(|(id, _)| id.clone()),
        rule_verdict: rule_verdict.map(|(_, v)| v),
        detail,
    })
}

// ---------------------------------------------------------------------------
// Portable Sigma YAML renderer (zero external YAML crate required)
// ---------------------------------------------------------------------------

/// Render a validated [`DetectionRule`] as a portable Sigma v2 YAML document.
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
    if !rule.all_of.is_empty() {
        out.push_str("  selection_all:\n");
        write_sigma_filter_map(&mut out, &rule.all_of, "    ");
        cond_parts.push("selection_all".to_string());
    }
    if !rule.any_of.is_empty() {
        out.push_str("  selection_any:\n");
        for f in &rule.any_of {
            let (key, val) = sigma_predicate_kv(f);
            out.push_str(&format!("    - {key}: {val}\n"));
        }
        cond_parts.push("selection_any".to_string());
    }
    if !rule.none_of.is_empty() {
        out.push_str("  filter_exclude:\n");
        for f in &rule.none_of {
            let (key, val) = sigma_predicate_kv(f);
            out.push_str(&format!("    - {key}: {val}\n"));
        }
    }

    let mut condition = cond_parts.join(" and ");
    if !rule.none_of.is_empty() {
        condition = format!("{condition} and not filter_exclude");
    }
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

fn write_sigma_filter_map(out: &mut String, filters: &[QueryFilter], indent: &str) {
    // Group repeated Sigma keys into YAML lists so duplicate keys are never emitted.
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in filters {
        if f.op == FilterOp::In {
            let field = if f.field == "_line" {
                "keywords".to_string()
            } else {
                f.field.clone()
            };
            let vals = f
                .value
                .as_deref()
                .and_then(|v| parse_in_values(v).ok())
                .unwrap_or_default();
            let entry = grouped.entry(field).or_default();
            for v in vals {
                entry.push(yaml_quote(&v));
            }
        } else {
            let (k, v) = sigma_predicate_kv(f);
            grouped.entry(k).or_default().push(v);
        }
    }
    for (k, vals) in grouped {
        if vals.len() == 1 {
            out.push_str(&format!("{indent}{k}: {}\n", vals[0]));
        } else {
            out.push_str(&format!("{indent}{k}:\n"));
            for v in vals {
                out.push_str(&format!("{indent}  - {v}\n"));
            }
        }
    }
}

fn sigma_predicate_kv(f: &QueryFilter) -> (String, String) {
    let field = if f.field == "_line" {
        "keywords".to_string()
    } else {
        f.field.clone()
    };
    let val = f.value.as_deref().unwrap_or("");
    match f.op {
        FilterOp::Exists => (format!("{field}|exists"), "true".to_string()),
        FilterOp::Eq => (field, yaml_quote(val)),
        FilterOp::Neq => (format!("{field}|not"), yaml_quote(val)),
        FilterOp::Contains => (format!("{field}|contains"), yaml_quote(val)),
        FilterOp::NotContains => (format!("{field}|not|contains"), yaml_quote(val)),
        FilterOp::ContainsIgnoreCase => (format!("{field}|contains"), yaml_quote(val)),
        FilterOp::Prefix => (format!("{field}|startswith"), yaml_quote(val)),
        FilterOp::Regex => (format!("{field}|re"), yaml_quote(val)),
        FilterOp::NotRegex => (format!("{field}|not|re"), yaml_quote(val)),
        FilterOp::In => {
            let items = parse_in_values(val).unwrap_or_default();
            let inline = items
                .iter()
                .map(|s| yaml_quote(s))
                .collect::<Vec<_>>()
                .join(", ");
            (field, format!("[{inline}]"))
        }
        FilterOp::Gt => (format!("{field}|gt"), val.trim().to_string()),
        FilterOp::Gte => (format!("{field}|gte"), val.trim().to_string()),
        FilterOp::Lt => (format!("{field}|lt"), val.trim().to_string()),
        FilterOp::Lte => (format!("{field}|lte"), val.trim().to_string()),
        FilterOp::Cidr => (format!("{field}|cidr"), yaml_quote(val)),
    }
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
    /// Supports standard Sigma `title`, `id`, `description`, `level`, `tags` (`attack.tXXXX`),
    /// and `detection` (`selection` / `filter` / `timeframe` / `condition` with `|contains`,
    /// `|startswith`, `|endswith`, `|re`, `|cidr`, `|exists`, `|gt`/`|gte`/`|lt`/`|lte`, `|all`,
    /// `|not`, `|cased`, list ORs, `not`, `1 of ...`, `all of ...`, and `| count() [by ...] >= N`).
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

        let raw_condition = yaml_map_str(det_entries, "condition")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TelemetryError::failed("Sigma YAML `detection` is missing required `condition`")
            })?;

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
        let preds = compile_sigma_condition(&cond_expr, &blocks)?;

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

fn split_sigma_condition_agg(raw: &str) -> Result<(String, u32, Vec<String>), TelemetryError> {
    let Some((expr, agg)) = raw.split_once('|') else {
        return Ok((raw.trim().to_string(), DEFAULT_RULE_THRESHOLD, Vec::new()));
    };
    let agg_trim = agg.trim();
    // Expect: `count(...) [by field1, field2] (>= | >) N`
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
        num.saturating_add(1)
    } else {
        num
    };
    if !lhs.to_ascii_lowercase().starts_with("count(") {
        return Err(TelemetryError::failed(format!(
            "unsupported Sigma aggregation function '{lhs}' (expected `count(...)`)"
        )));
    }
    let after_paren = lhs
        .split_once(')')
        .map(|(_, rest)| rest.trim())
        .ok_or_else(|| TelemetryError::failed(format!("unclosed count() in '{lhs}'")))?;
    let mut group_by = Vec::new();
    if !after_paren.is_empty() {
        let by_rest = after_paren
            .strip_prefix("by ")
            .or_else(|| after_paren.strip_prefix("BY "))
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
    }
    Ok((expr.trim().to_string(), threshold, group_by))
}

struct CompiledSigmaPredicates {
    all_of: Vec<QueryFilter>,
    any_of: Vec<QueryFilter>,
    none_of: Vec<QueryFilter>,
}

fn compile_sigma_condition(
    expr: &str,
    blocks: &BTreeMap<String, &YamlValue>,
) -> Result<CompiledSigmaPredicates, TelemetryError> {
    let mut all_of: Vec<QueryFilter> = Vec::new();
    let mut any_of: Vec<QueryFilter> = Vec::new();
    let mut none_of: Vec<QueryFilter> = Vec::new();

    let clauses = split_top_level_keyword(expr, "and")?;
    for raw_clause in clauses {
        let clause = strip_outer_parens(raw_clause.trim());
        if clause.is_empty() {
            return Err(TelemetryError::failed(format!(
                "empty clause in Sigma condition '{expr}'"
            )));
        }
        if let Some(neg) = strip_leading_keyword(clause, "not") {
            let neg_inner = strip_outer_parens(neg.trim());
            let neg_names = resolve_sigma_block_refs(neg_inner, blocks, true)?;
            for name in neg_names {
                let val = blocks.get(&name).ok_or_else(|| {
                    TelemetryError::failed(format!(
                        "Sigma condition references unknown block '{name}'"
                    ))
                })?;
                compile_sigma_block_into_none(val, &mut none_of)?;
            }
        } else if let Some(rest) = strip_leading_keyword(clause, "1 of") {
            let names = match_sigma_wildcard_blocks(rest.trim(), blocks)?;
            if names.is_empty() {
                return Err(TelemetryError::failed(format!(
                    "Sigma condition '1 of {}' matched no detection blocks",
                    rest.trim()
                )));
            }
            if names.len() == 1 {
                let val = blocks[&names[0]];
                compile_sigma_positive_block(val, &mut all_of, &mut any_of)?;
            } else {
                for name in names {
                    let val = blocks[&name];
                    compile_sigma_block_into_any(val, &mut any_of)?;
                }
            }
        } else if let Some(rest) = strip_leading_keyword(clause, "all of") {
            let names = match_sigma_wildcard_blocks(rest.trim(), blocks)?;
            if names.is_empty() {
                return Err(TelemetryError::failed(format!(
                    "Sigma condition 'all of {}' matched no detection blocks",
                    rest.trim()
                )));
            }
            for name in names {
                let val = blocks[&name];
                compile_sigma_positive_block(val, &mut all_of, &mut any_of)?;
            }
        } else {
            let or_parts = split_top_level_keyword(clause, "or")?;
            if or_parts.len() > 1 {
                for part in or_parts {
                    let p = strip_outer_parens(part.trim());
                    let val = blocks.get(p).ok_or_else(|| {
                        TelemetryError::failed(format!(
                            "Sigma condition references unknown block '{p}'"
                        ))
                    })?;
                    compile_sigma_block_into_any(val, &mut any_of)?;
                }
            } else {
                let val = blocks.get(clause).ok_or_else(|| {
                    TelemetryError::failed(format!(
                        "Sigma condition references unknown block '{clause}'"
                    ))
                })?;
                compile_sigma_positive_block(val, &mut all_of, &mut any_of)?;
            }
        }
    }

    Ok(CompiledSigmaPredicates {
        all_of,
        any_of,
        none_of,
    })
}

fn resolve_sigma_block_refs(
    expr: &str,
    blocks: &BTreeMap<String, &YamlValue>,
    allow_or: bool,
) -> Result<Vec<String>, TelemetryError> {
    let trimmed = strip_outer_parens(expr.trim());
    if let Some(rest) =
        strip_leading_keyword(trimmed, "1 of").or_else(|| strip_leading_keyword(trimmed, "all of"))
    {
        return match_sigma_wildcard_blocks(rest.trim(), blocks);
    }
    if allow_or {
        let parts = split_top_level_keyword(trimmed, "or")?;
        if parts.len() > 1 {
            let mut out = Vec::new();
            for p in parts {
                out.extend(resolve_sigma_block_refs(p.trim(), blocks, true)?);
            }
            return Ok(out);
        }
    }
    if !blocks.contains_key(trimmed) {
        return Err(TelemetryError::failed(format!(
            "Sigma condition references unknown block '{trimmed}'"
        )));
    }
    Ok(vec![trimmed.to_string()])
}

fn match_sigma_wildcard_blocks(
    pattern: &str,
    blocks: &BTreeMap<String, &YamlValue>,
) -> Result<Vec<String>, TelemetryError> {
    let pat = pattern.trim();
    if pat == "them" {
        return Ok(blocks.keys().cloned().collect());
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return Ok(blocks
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect());
    }
    if blocks.contains_key(pat) {
        return Ok(vec![pat.to_string()]);
    }
    Err(TelemetryError::failed(format!(
        "Sigma condition selector '{pat}' matched no blocks"
    )))
}

fn compile_sigma_positive_block(
    val: &YamlValue,
    all_of: &mut Vec<QueryFilter>,
    any_of: &mut Vec<QueryFilter>,
) -> Result<(), TelemetryError> {
    match val {
        YamlValue::Map(entries) => {
            for (raw_key, v) in entries {
                let (filters, is_all) = compile_sigma_entry(raw_key, v, false)?;
                if is_all || filters.len() == 1 {
                    all_of.extend(filters);
                } else if any_of.is_empty() {
                    any_of.extend(filters);
                } else {
                    // Combine multiple OR alternatives into a single regex filter if possible.
                    if let Some(combined) = collapse_or_filters_to_single(&filters) {
                        all_of.push(combined);
                    } else {
                        return Err(TelemetryError::failed(format!(
                            "Sigma block key '{raw_key}' has multiple OR alternatives that cannot be combined alongside existing `any_of` predicates"
                        )));
                    }
                }
            }
            Ok(())
        }
        YamlValue::Seq(items) => {
            for item in items {
                match item {
                    YamlValue::Map(entries) => {
                        if entries.len() == 1 {
                            let (k, v) = &entries[0];
                            let (filters, _is_all) = compile_sigma_entry(k, v, false)?;
                            any_of.extend(filters);
                        } else {
                            return Err(TelemetryError::failed(
                                "Sigma sequence-of-mappings with multi-key objects is not supported in a single rule; split into separate rules",
                            ));
                        }
                    }
                    other => {
                        if let Some(s) = other.as_scalar() {
                            any_of.push(QueryFilter {
                                field: "_line".to_string(),
                                op: FilterOp::ContainsIgnoreCase,
                                value: Some(s.to_string()),
                            });
                        } else {
                            return Err(TelemetryError::failed(
                                "unsupported item inside Sigma detection sequence",
                            ));
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Err(TelemetryError::failed(
            "Sigma detection block must be a mapping or sequence",
        )),
    }
}

fn compile_sigma_block_into_any(
    val: &YamlValue,
    any_of: &mut Vec<QueryFilter>,
) -> Result<(), TelemetryError> {
    match val {
        YamlValue::Map(entries) => {
            if entries.len() != 1 {
                return Err(TelemetryError::failed(
                    "Sigma OR across multi-field selection blocks is not supported in one flat rule; combine with single-field selections or split rules",
                ));
            }
            let (k, v) = &entries[0];
            let (filters, is_all) = compile_sigma_entry(k, v, false)?;
            if is_all && filters.len() > 1 {
                return Err(TelemetryError::failed(format!(
                    "Sigma '|all' modifier on '{k}' cannot be used inside an OR block"
                )));
            }
            any_of.extend(filters);
            Ok(())
        }
        YamlValue::Seq(_) => {
            let mut dummy_all = Vec::new();
            compile_sigma_positive_block(val, &mut dummy_all, any_of)
        }
        _ => Err(TelemetryError::failed(
            "Sigma detection block must be a mapping or sequence",
        )),
    }
}

fn compile_sigma_block_into_none(
    val: &YamlValue,
    none_of: &mut Vec<QueryFilter>,
) -> Result<(), TelemetryError> {
    match val {
        YamlValue::Map(entries) => {
            for (k, v) in entries {
                let (filters, _) = compile_sigma_entry(k, v, true)?;
                none_of.extend(filters);
            }
            Ok(())
        }
        YamlValue::Seq(items) => {
            for item in items {
                match item {
                    YamlValue::Map(entries) => {
                        for (k, v) in entries {
                            let (filters, _) = compile_sigma_entry(k, v, true)?;
                            none_of.extend(filters);
                        }
                    }
                    other => {
                        if let Some(s) = other.as_scalar() {
                            none_of.push(QueryFilter {
                                field: "_line".to_string(),
                                op: FilterOp::ContainsIgnoreCase,
                                value: Some(s.to_string()),
                            });
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Err(TelemetryError::failed(
            "Sigma filter block must be a mapping or sequence",
        )),
    }
}

/// Compile one Sigma `field|mod1|mod2: value_or_list` entry.
/// Returns `(filters, is_all)`. When `is_all` is true, every filter must match (AND); otherwise
/// multiple filters represent OR alternatives.
fn compile_sigma_entry(
    raw_key: &str,
    val: &YamlValue,
    in_negated_block: bool,
) -> Result<(Vec<QueryFilter>, bool), TelemetryError> {
    let parts: Vec<&str> = raw_key.split('|').collect();
    let raw_field = parts[0].trim();
    let field = if raw_field.eq_ignore_ascii_case("keywords") {
        "_line".to_string()
    } else {
        raw_field.to_string()
    };
    let mods: Vec<String> = parts[1..]
        .iter()
        .map(|m| m.trim().to_ascii_lowercase())
        .collect();

    let mut is_not = false;
    let mut is_all = false;
    let mut is_cased = false;
    let mut op_mod: Option<&str> = None;

    for m in &mods {
        match m.as_str() {
            "not" => is_not = !is_not,
            "all" => is_all = true,
            "cased" => is_cased = true,
            "i" | "ignorecase" => is_cased = false,
            "contains" | "startswith" | "endswith" | "re" | "cidr" | "exists" | "gt" | "gte"
            | "lt" | "lte" => {
                op_mod = Some(m.as_str());
            }
            other => {
                return Err(TelemetryError::failed(format!(
                    "unsupported Sigma field modifier '|{other}' on '{raw_key}'"
                )));
            }
        }
    }

    if op_mod == Some("exists") {
        let b = match val {
            YamlValue::Bool(b) => *b,
            YamlValue::Scalar(s) => s.eq_ignore_ascii_case("true"),
            _ => {
                return Err(TelemetryError::failed(format!(
                    "Sigma modifier '|exists' on '{raw_key}' expects a boolean"
                )));
            }
        };
        let eff = if is_not { !b } else { b };
        if !eff {
            return Err(TelemetryError::failed(format!(
                "negated '|exists: false' on '{raw_key}' is only supported inside a `filter` block"
            )));
        }
        return Ok((
            vec![QueryFilter {
                field,
                op: FilterOp::Exists,
                value: None,
            }],
            false,
        ));
    }

    let scalars: Vec<String> = match val {
        YamlValue::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_scalar().ok_or_else(|| {
                    TelemetryError::failed(format!(
                        "non-scalar list element under Sigma field '{raw_key}'"
                    ))
                })?;
                out.push(s.to_string());
            }
            out
        }
        other => {
            let s = other.as_scalar().ok_or_else(|| {
                TelemetryError::failed(format!("expected scalar value for Sigma field '{raw_key}'"))
            })?;
            vec![s.to_string()]
        }
    };

    if scalars.is_empty() {
        return Err(TelemetryError::failed(format!(
            "empty value list for Sigma field '{raw_key}'"
        )));
    }

    // Plain list without modifier or wildcards -> compact `FilterOp::In` when not negated and not `|all`.
    if op_mod.is_none()
        && !is_not
        && !is_all
        && scalars.len() > 1
        && !scalars.iter().any(|s| s.contains('*'))
    {
        let json_arr = serde_json::to_string(&scalars).expect("json array");
        return Ok((
            vec![QueryFilter {
                field,
                op: FilterOp::In,
                value: Some(json_arr),
            }],
            false,
        ));
    }

    let mut compiled = Vec::with_capacity(scalars.len());
    for s in &scalars {
        let f = build_single_sigma_filter(&field, op_mod, is_not, is_cased, s)?;
        compiled.push(f);
    }

    if is_all {
        return Ok((compiled, true));
    }

    // If multiple values exist in a positive map entry (not negated block), collapse
    // regex/contains/startswith/endswith into a single Regex filter so multiple multi-value keys
    // in one `selection` map work seamlessly together as AND-of-ORs!
    if compiled.len() > 1 && !in_negated_block {
        if let Some(single) = collapse_or_filters_to_single(&compiled) {
            return Ok((vec![single], false));
        }
    }

    Ok((compiled, false))
}

fn build_single_sigma_filter(
    field: &str,
    op_mod: Option<&str>,
    is_not: bool,
    is_cased: bool,
    val: &str,
) -> Result<QueryFilter, TelemetryError> {
    let (op, value) = match op_mod {
        None => {
            if val.contains('*') && !is_not {
                sigma_wildcard_to_filter(val, is_cased)
            } else if is_not {
                (FilterOp::Neq, val.to_string())
            } else {
                (FilterOp::Eq, val.to_string())
            }
        }
        Some("contains") => {
            if is_not {
                (FilterOp::NotContains, val.to_string())
            } else if is_cased {
                (FilterOp::Contains, val.to_string())
            } else {
                (FilterOp::ContainsIgnoreCase, val.to_string())
            }
        }
        Some("startswith") => {
            if is_not {
                (FilterOp::NotRegex, format!("^{}", regex::escape(val)))
            } else {
                (FilterOp::Prefix, val.to_string())
            }
        }
        Some("endswith") => {
            let pat = if is_cased {
                format!("{}$", regex::escape(val))
            } else {
                format!("(?i){}$", regex::escape(val))
            };
            if is_not {
                (FilterOp::NotRegex, pat)
            } else {
                (FilterOp::Regex, pat)
            }
        }
        Some("re") => {
            if is_not {
                (FilterOp::NotRegex, val.to_string())
            } else {
                (FilterOp::Regex, val.to_string())
            }
        }
        Some("cidr") => {
            if is_not {
                return Err(TelemetryError::failed(
                    "Sigma '|not|cidr' is not supported; place CIDR exclusions in a `filter` block",
                ));
            }
            (FilterOp::Cidr, val.to_string())
        }
        Some("gt") => (
            if is_not { FilterOp::Lte } else { FilterOp::Gt },
            val.to_string(),
        ),
        Some("gte") => (
            if is_not { FilterOp::Lt } else { FilterOp::Gte },
            val.to_string(),
        ),
        Some("lt") => (
            if is_not { FilterOp::Gte } else { FilterOp::Lt },
            val.to_string(),
        ),
        Some("lte") => (
            if is_not { FilterOp::Gt } else { FilterOp::Lte },
            val.to_string(),
        ),
        Some(other) => {
            return Err(TelemetryError::failed(format!(
                "unsupported Sigma modifier '|{other}'"
            )));
        }
    };
    Ok(QueryFilter {
        field: field.to_string(),
        op,
        value: Some(value),
    })
}

fn sigma_wildcard_to_filter(val: &str, is_cased: bool) -> (FilterOp, String) {
    let starts_star = val.starts_with('*');
    let ends_star = val.ends_with('*');
    let inner = val.trim_matches('*');
    if !inner.contains('*') && !inner.is_empty() {
        if starts_star && ends_star {
            return if is_cased {
                (FilterOp::Contains, inner.to_string())
            } else {
                (FilterOp::ContainsIgnoreCase, inner.to_string())
            };
        }
        if !starts_star && ends_star {
            return (FilterOp::Prefix, inner.to_string());
        }
    }
    let escaped: Vec<String> = val.split('*').map(regex::escape).collect();
    let prefix = if is_cased { "" } else { "(?i)" };
    (FilterOp::Regex, format!("{prefix}^{}$", escaped.join(".*")))
}

fn collapse_or_filters_to_single(filters: &[QueryFilter]) -> Option<QueryFilter> {
    if filters.is_empty() {
        return None;
    }
    let field = &filters[0].field;
    if !filters.iter().all(|f| &f.field == field) {
        return None;
    }
    // If all are `Eq`, emit `In`.
    if filters.iter().all(|f| f.op == FilterOp::Eq) {
        let vals: Vec<&str> = filters.iter().filter_map(|f| f.value.as_deref()).collect();
        return Some(QueryFilter {
            field: field.clone(),
            op: FilterOp::In,
            value: Some(serde_json::to_string(&vals).ok()?),
        });
    }
    // Combine positive string/regex predicates on the same field into a single Regex alternation.
    let mut alts = Vec::with_capacity(filters.len());
    for f in filters {
        let v = f.value.as_deref()?;
        let pat = match f.op {
            FilterOp::Eq => format!("^{}$", regex::escape(v)),
            FilterOp::Contains => regex::escape(v),
            FilterOp::ContainsIgnoreCase => format!("(?i){}", regex::escape(v)),
            FilterOp::Prefix => format!("^{}", regex::escape(v)),
            FilterOp::Regex => format!("(?:{v})"),
            _ => return None,
        };
        alts.push(pat);
    }
    Some(QueryFilter {
        field: field.clone(),
        op: FilterOp::Regex,
        value: Some(format!("(?:{})", alts.join("|"))),
    })
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps_all = true;
            for (idx, ch) in t.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 && idx + 1 < t.len() {
                            wraps_all = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps_all && depth == 0 {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

fn strip_leading_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let t = s.trim_start();
    if t.len() <= kw.len() {
        return None;
    }
    if t[..kw.len()].eq_ignore_ascii_case(kw) {
        let rest = &t[kw.len()..];
        if rest.starts_with(char::is_whitespace) || rest.starts_with('(') {
            return Some(rest.trim_start());
        }
    }
    None
}

fn split_top_level_keyword(expr: &str, kw: &str) -> Result<Vec<String>, TelemetryError> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = expr.as_bytes();
    let kw_len = kw.len();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(TelemetryError::failed(format!(
                        "unmatched ')' in Sigma condition '{expr}'"
                    )));
                }
            }
            _ if depth == 0 && i + kw_len <= bytes.len() => {
                let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
                let next_ok = i + kw_len == bytes.len()
                    || bytes[i + kw_len].is_ascii_whitespace()
                    || bytes[i + kw_len] == b'(';
                if prev_ok && next_ok && expr[i..i + kw_len].eq_ignore_ascii_case(kw) {
                    parts.push(expr[start..i].trim().to_string());
                    i += kw_len;
                    start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err(TelemetryError::failed(format!(
            "unclosed '(' in Sigma condition '{expr}'"
        )));
    }
    parts.push(expr[start..].trim().to_string());
    Ok(parts)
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
    let mut lines = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let stripped = strip_yaml_comment(raw);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = stripped.bytes().take_while(|&b| b == b' ').count();
        if stripped[..indent].contains('\t') {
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
    parse_yaml_block(&lines, &mut pos, lines[0].indent, 0)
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
        let item_indent = base_indent + 2;
        *pos += 1;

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
            map_entries.push((k, val));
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
                map_entries.push((sk, sval));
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
        entries.push((key, val));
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
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let items = split_yaml_flow_list(inner, line_no)?;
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
    match trimmed {
        "null" | "~" => Ok(YamlValue::Null),
        "true" | "True" | "TRUE" => Ok(YamlValue::Bool(true)),
        "false" | "False" | "FALSE" => Ok(YamlValue::Bool(false)),
        other => Ok(YamlValue::Scalar(other.to_string())),
    }
}

fn split_yaml_flow_list(inner: &str, line_no: usize) -> Result<Vec<String>, TelemetryError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in inner.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if in_double {
            cur.push(ch);
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            ',' => {
                let item = cur.trim().to_string();
                if !item.is_empty() {
                    out.push(item);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_double || in_single {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: unterminated quoted string in flow sequence"
        )));
    }
    let last = cur.trim().to_string();
    if !last.is_empty() {
        out.push(last);
    }
    Ok(out)
}

fn split_yaml_kv(line: &str) -> Option<(String, &str)> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b':' => {
                let next_is_sep = idx + 1 == bytes.len() || bytes[idx + 1] == b' ';
                if next_is_sep {
                    let raw_key = line[..idx].trim();
                    let key = if raw_key.starts_with('"') {
                        parse_yaml_double_quoted(raw_key, 0).ok()?
                    } else if raw_key.starts_with('\'') {
                        parse_yaml_single_quoted(raw_key, 0).ok()?
                    } else {
                        raw_key.to_string()
                    };
                    if key.is_empty() {
                        return None;
                    }
                    return Some((key, &line[idx + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn parse_yaml_double_quoted(raw: &str, line_no: usize) -> Result<String, TelemetryError> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(TelemetryError::failed(format!(
            "YAML line {line_no}: unterminated double-quoted string"
        )));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                    TelemetryError::failed(format!(
                        "YAML line {line_no}: invalid \\u escape '\\u{hex}'"
                    ))
                })?;
                let c = char::from_u32(code).ok_or_else(|| {
                    TelemetryError::failed(format!(
                        "YAML line {line_no}: invalid unicode scalar \\u{hex}"
                    ))
                })?;
                out.push(c);
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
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
    Ok(raw[1..raw.len() - 1].replace("''", "'"))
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
            "process.args|contains: \"/var/run/secrets/kubernetes.io/serviceaccount/token\""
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
}
