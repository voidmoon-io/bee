//! The skills bee ships under `skills/` load with no warnings, and every agent names only tools bee
//! knows (impact-pivot issue 04).

use bee::SkillRegistry;

#[test]
fn shipped_skills_load_cleanly_and_name_known_tools() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
    let registry = SkillRegistry::discover(&[root]);
    assert!(
        registry.warnings().is_empty(),
        "{:?}",
        registry
            .warnings()
            .iter()
            .map(|w| format!("{}: {}", w.path.display(), w.reason))
            .collect::<Vec<_>>()
    );
    assert!(registry.iter().any(|s| s.name == "impact-pivot"));
    assert!(registry.iter().any(|s| s.name == "zword"));
    let agents: Vec<_> = registry.agents().collect();
    let names: Vec<&str> = agents.iter().map(|a| a.name.as_str()).collect();
    for expected in [
        "pivot-backward",
        "pivot-blocker",
        "pivot-chain",
        "pivot-conditions",
        "pivot-entry",
        "pivot-skeptic",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} missing from {names:?}"
        );
    }
    for agent in agents {
        for tool in agent.tools.iter().chain(&agent.optional_tools) {
            assert!(
                bee::tools::is_known_tool(tool),
                "{}: unknown tool {tool}",
                agent.name
            );
        }
        assert_eq!(agent.max_spend_usd, Some(10.0), "{}", agent.name);
    }
}
