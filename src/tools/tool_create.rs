//! `tool_create` (MOON-374): the model writes a Tier 1 script tool mid-session.
//!
//! The tool it writes is a plugin like any other (see [`crate::plugins`]): a TypeScript script in
//! the zero-ambient PsychoScript VM that can call only the tools its `uses` lists that the session
//! offers, each call going through the per-call path. So a created tool adds no capability: its
//! effect is the strongest of its `uses`, it can never be session control, and it cannot take the
//! name of a built-in, MCP or operator tool. Its results carry [`crate::provider::Provenance::Child`],
//! because the model wrote its script.
//!
//! - `scope = "session"` registers it in the live registry for the rest of the session, with no
//!   disk writes. Redefining a tool this session created replaces it.
//! - `scope = "candidate"` writes a revision under `<plugins>/candidates/<name>/<id>/` for the
//!   operator to promote with `bee plugin promote`. It never activates on its own.
//!
//! Either way, `test_inputs` are run first through the same path as a real call, and any failure
//! leaves the registry as it was. The tool runs only in the session call path ([`crate::call`]),
//! which holds the registry; the plain registry fallback and durable sessions refuse it.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::plugins::{self, Draft, Origin, Plugin};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::runtime::{EffectClass, ToolFailure};
use crate::tools::{Tool, ToolRegistry, ToolResult};

pub const NAME: &str = "tool_create";
/// Most tools one session may create (redefinitions of one name count once).
pub const MAX_SESSION_TOOLS: usize = 32;
/// Most test inputs one call may run.
pub const MAX_TEST_INPUTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Session,
    Candidate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    name: String,
    description: String,
    source: String,
    #[serde(default)]
    uses: Vec<String>,
    #[serde(default)]
    parameters: Option<Value>,
    #[serde(default)]
    output_schema: Option<Value>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    test_inputs: Vec<Value>,
    #[serde(default = "default_scope")]
    scope: Scope,
}

fn default_scope() -> Scope {
    Scope::Session
}

/// A checked `tool_create` call.
pub struct Request {
    pub plugin: Plugin,
    pub test_inputs: Vec<Value>,
    pub scope: Scope,
}

fn fail(msg: impl Into<String>, fix: &str) -> ToolFailure {
    ToolFailure::precondition(msg.into(), fix)
}

/// Parse and validate a call against the live `registry`: the definition itself, that every
/// `uses` entry is a tool the session offers to scripts, and that the name is free (or names a
/// tool this session created).
pub fn check(registry: &ToolRegistry, arguments: &Value) -> Result<Request, ToolFailure> {
    if !plugins::enabled() {
        return Err(fail(
            "plugins are disabled (BEE_PLUGINS=off)",
            "Do the work with the tools you have.",
        ));
    }
    let args: Args = serde_json::from_value(arguments.clone())
        .map_err(|e| ToolFailure::invalid_args(NAME, e.to_string()))?;
    if args.test_inputs.len() > MAX_TEST_INPUTS {
        return Err(ToolFailure::invalid_args(
            NAME,
            format!("at most {MAX_TEST_INPUTS} test_inputs"),
        ));
    }
    let draft = Draft {
        name: args.name,
        description: args.description,
        source: args.source,
        uses: args.uses,
        parameters: args.parameters,
        output_schema: args.output_schema,
        timeout_secs: args.timeout_secs,
    };
    let plugin = plugins::build(draft, std::path::Path::new(""), Origin::Agent)
        .map_err(|e| fail(e, "Fix the definition and call tool_create again."))?;
    let unavailable: Vec<&str> = plugin
        .uses
        .iter()
        .map(String::as_str)
        .filter(|u| {
            !registry.contains(u) || !registry.is_codemode_callable(u) || registry.is_script_tool(u)
        })
        .collect();
    if !unavailable.is_empty() {
        return Err(fail(
            format!(
                "`uses` lists tools this session does not offer to scripts: {}",
                unavailable.join(", ")
            ),
            "List only tools you can call from codemode now (not codemode or another plugin).",
        ));
    }
    match registry.plugin(&plugin.name) {
        Some(p) if p.origin == Origin::Agent => {}
        Some(_) => {
            return Err(fail(
                format!("`{}` is an operator or project plugin", plugin.name),
                "Pick another name.",
            ))
        }
        None if registry.contains(&plugin.name) => {
            return Err(fail(
                format!("a tool named `{}` is already registered", plugin.name),
                "Pick another name.",
            ))
        }
        None if args.scope == Scope::Session && agent_tools(registry) >= MAX_SESSION_TOOLS => {
            return Err(fail(
                format!("this session already created {MAX_SESSION_TOOLS} tools"),
                "Redefine one you created instead.",
            ))
        }
        None => {}
    }
    // A candidate that could not be written is refused before any test runs.
    if args.scope == Scope::Candidate {
        let root = plugins::user_dir().ok_or_else(|| {
            ToolFailure::unavailable("no plugin directory (set HOME or XDG_CONFIG_HOME)", None)
        })?;
        plugins::candidates::can_propose(&root, &plugin.name)
            .and_then(|()| plugins::manifest_toml(&plugin).map(drop))
            .map_err(|e| fail(e, "Use scope \"session\", or fix the definition."))?;
    }
    Ok(Request {
        plugin,
        test_inputs: args.test_inputs,
        scope: args.scope,
    })
}

fn agent_tools(registry: &ToolRegistry) -> usize {
    registry
        .registered_names()
        .iter()
        .filter(|n| {
            registry
                .plugin(n)
                .is_some_and(|p| p.origin == Origin::Agent)
        })
        .count()
}

/// The success text for a created tool.
pub fn created_text(
    req: &Request,
    tests: &[String],
    candidate: Option<&plugins::candidates::Candidate>,
) -> String {
    let p = &req.plugin;
    let uses = if p.uses.is_empty() {
        "no tools".to_string()
    } else {
        p.uses.join(", ")
    };
    let mut out = match candidate {
        None => format!(
            "Created `{}` for this session ({:?}, uses {uses}). Call it directly, or as \
             tools.{} in codemode.",
            p.name, p.effect, p.name
        ),
        Some(c) => format!(
            "Proposed `{}` as candidate {} ({:?}, uses {uses}) at {}. It is not active: the \
             operator reviews it and runs `bee plugin promote {}` to load it in later sessions.",
            p.name,
            c.id,
            p.effect,
            c.dir.display(),
            p.name
        ),
    };
    for (i, t) in tests.iter().enumerate() {
        out.push_str(&format!("\n\ntest {}: {t}", i + 1));
    }
    out
}

/// The registry entry. Its work is done in [`crate::call`], which holds the registry; reaching
/// `call` means the caller had no session call path.
pub struct ToolCreate;

#[async_trait::async_trait]
impl Tool for ToolCreate {
    fn name(&self) -> &'static str {
        NAME
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: NAME.to_string(),
            description: "Write a new tool as a TypeScript script, for work you will repeat. \
                The script runs like a codemode script: `inputs` holds the call's arguments, \
                `await tools.<name>(args)` calls a tool listed in `uses`, and the value it \
                returns is the result (a string is returned as text). It has no clock, \
                randomness, files, network or environment of its own, and can only call the \
                `uses` tools this session already has, so it adds no permission. \
                scope=\"session\" (default) makes it callable for the rest of this session; \
                calling again with the same name replaces it. scope=\"candidate\" proposes it to \
                the operator for future sessions instead. test_inputs run first; any failure \
                leaves nothing registered."
                .to_string(),
            parameters: json!({
                "type": "object",
                "required": ["name", "description", "source"],
                "additionalProperties": false,
                "properties": {
                    "name": {"type": "string", "description": "a-z, 0-9 and _, 2–48 characters, starting with a letter. Not an existing tool's name."},
                    "description": {"type": "string", "description": "What the tool does and when to use it, as the model will see it."},
                    "source": {"type": "string", "description": "The TypeScript body. Read arguments from `inputs`; `return` the result."},
                    "uses": {"type": "array", "items": {"type": "string"}, "description": "Tools the script may call. Each must be one you can call from codemode now."},
                    "parameters": {"type": "object", "description": "JSON Schema (type: object) for the arguments. Default: no arguments."},
                    "output_schema": {"type": "object", "description": "Optional JSON Schema the returned value must match."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": plugins::MAX_TIMEOUT_SECS},
                    "test_inputs": {"type": "array", "items": {"type": "object"}, "maxItems": MAX_TEST_INPUTS, "description": "Arguments to run the tool on before creating it."},
                    "scope": {"type": "string", "enum": ["session", "candidate"]}
                }
            }),
        }
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolFailure::unavailable(
            "tool_create needs a live session (it is not available in durable sessions or \
             outside the session loop)",
            None,
        )
        .into_tool_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> ToolRegistry {
        let mut r = ToolRegistry::new();
        for t in ["read_file", "write_file", "codemode", "finish"] {
            r.register(t).unwrap();
        }
        r.insert(Box::new(ToolCreate));
        r
    }

    fn args(extra: Value) -> Value {
        let mut a = json!({
            "name": "first_line",
            "description": "First line of a file.",
            "source": "const r = await tools.read_file({ path: inputs.path });\nreturn r.text.split('\\n')[0];",
            "uses": ["read_file"],
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
        });
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    }

    #[test]
    fn a_read_only_composition_checks_out() {
        let req = check(&registry(), &args(json!({}))).unwrap();
        assert_eq!(req.plugin.effect, EffectClass::PureRead);
        assert_eq!(req.plugin.origin, Origin::Agent);
        assert_eq!(req.scope, Scope::Session);
        assert_eq!(req.plugin.floor(), crate::provider::Provenance::Child);
    }

    #[test]
    fn uses_must_be_offered_to_scripts() {
        let r = registry();
        for (uses, bad) in [
            (json!(["bash"]), "bash"),
            (json!(["codemode"]), "codemode"),
            (json!(["finish"]), "session control"),
        ] {
            let err = check(&r, &args(json!({"uses": uses})))
                .err()
                .unwrap()
                .message;
            assert!(err.contains(bad), "{uses}: {err}");
        }
    }

    #[test]
    fn names_of_existing_tools_are_refused() {
        let mut r = registry();
        let err = check(&r, &args(json!({"name": "read_file"})))
            .err()
            .unwrap()
            .message;
        assert!(err.contains("built-in"), "{err}");
        // An operator plugin's name.
        let mut p = check(&r, &args(json!({"name": "mine"}))).unwrap().plugin;
        p.origin = Origin::User;
        r.insert(Box::new(crate::plugins::PluginTool::new(p)));
        let err = check(&r, &args(json!({"name": "mine"})))
            .err()
            .unwrap()
            .message;
        assert!(err.contains("operator"), "{err}");
        // A tool this session created can be redefined.
        let p = check(&r, &args(json!({"name": "again"}))).unwrap().plugin;
        r.insert(Box::new(crate::plugins::PluginTool::new(p)));
        assert!(check(&r, &args(json!({"name": "again"}))).is_ok());
    }

    #[test]
    fn bad_definitions_say_why() {
        let r = registry();
        let err = check(&r, &args(json!({"source": "return (;"})))
            .err()
            .unwrap()
            .message;
        assert!(err.contains("compile"), "{err}");
        let err = check(&r, &args(json!({"test_inputs": [{}, {}, {}, {}, {}, {}]})))
            .err()
            .unwrap()
            .message;
        assert!(err.contains("test_inputs"), "{err}");
        let err = check(&r, &args(json!({"scope": "forever"})))
            .err()
            .unwrap()
            .message;
        assert!(err.contains("candidate"), "{err}");
    }
}
