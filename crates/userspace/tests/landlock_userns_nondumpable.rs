//! Landlock userns mount masks must work from a non-dumpable process.
//!
//! Every session command makes the harness non-dumpable before it prepares a sandbox, and a
//! non-dumpable process's `/proc/self/*` files are root-owned, so the child's `uid_map` write used
//! to fail. `bee check` probed from a dumpable process and reported masks as available while
//! sessions refused nested carve-outs.
//!
//! This file holds a single test on purpose: it makes the whole test process non-dumpable.
#![cfg(target_os = "linux")]

use std::os::unix::ffi::OsStrExt;

use bee_common::AccessMode;
use bee_core::{CompiledPolicy, FsPrimitive};
use bee_userspace::hardening::{disable_core_dumps, set_non_dumpable};
use bee_userspace::landlock::{probe_abi, probe_userns};
use bee_userspace::LandlockPlan;

fn prefix(path: &std::path::Path, mode: AccessMode) -> FsPrimitive {
    FsPrimitive::Prefix {
        path: path.as_os_str().as_bytes().to_vec(),
        subtree: true,
        mode,
    }
}

fn sh(plan: &LandlockPlan, script: &str) -> std::process::ExitStatus {
    plan.command("/bin/sh", &["-c".into(), script.into()])
        .expect("build sandboxed command")
        .status()
        .expect("spawn sandboxed command")
}

#[test]
fn nested_carveout_masks_work_from_non_dumpable_process() {
    let Some(abi) = probe_abi() else {
        eprintln!("Landlock unavailable on this kernel; skipping");
        return;
    };
    // Asked while this process is still dumpable: if the host restricts unprivileged user
    // namespaces (AppArmor, sysctl), there are no masks to test.
    if !probe_userns() {
        eprintln!("unprivileged user namespaces are restricted on this host; skipping");
        return;
    }

    disable_core_dumps().expect("setrlimit RLIMIT_CORE");
    set_non_dumpable().expect("prctl PR_SET_DUMPABLE");
    assert!(
        probe_userns(),
        "userns probe must still succeed once the process is non-dumpable"
    );

    let base = std::env::temp_dir().join(format!("bee-ll-nondump-{}", std::process::id()));
    let work = base.join("work");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(work.join(".git")).unwrap();
    std::fs::create_dir_all(work.join(".bee")).unwrap();
    std::fs::write(work.join(".bee/secret"), "top-secret\n").unwrap();

    let compiled = CompiledPolicy {
        fs: vec![
            prefix(&work.join(".git"), AccessMode::READ),
            prefix(&work.join(".bee"), AccessMode::DENY),
            prefix(&work, AccessMode::READ.union(AccessMode::WRITE)),
        ],
        ..CompiledPolicy::default()
    };
    let plan = LandlockPlan::prepare(&compiled, abi, true).expect("plan with nested carve-outs");

    let w = work.display();
    assert!(
        sh(&plan, &format!("echo ok > {w}/out")).success(),
        "write in work must succeed (mount masks set up from a non-dumpable launcher)"
    );
    assert_eq!(
        std::fs::read_to_string(work.join("out")).unwrap().trim(),
        "ok"
    );
    assert!(
        !sh(&plan, &format!("echo x > {w}/.git/x")).success(),
        "write under the read-only .git carve-out must fail"
    );
    assert!(
        !sh(&plan, &format!("cat {w}/.bee/secret")).success(),
        "read under the denied .bee carve-out must fail"
    );

    let _ = std::fs::remove_dir_all(&base);
}
