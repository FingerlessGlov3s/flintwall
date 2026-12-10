//! Logd's release build traps arithmetic overflow, so a wrap in a number from the kernel, a
//! file or the wire is an abort the parent restarts and says, not a silent wrong value. The workspace
//! says so in Cargo.toml (read here, so a test fails if the setting goes), and a release test run
//! checks the compiled result.

#[test]
fn the_workspace_turns_overflow_checks_on_for_logd_only() {
    let t = include_str!("../../Cargo.toml").to_string();
    let logd = t
        .split("[profile.release.package.flintwall-logd]")
        .nth(1)
        .expect("a release profile section for flintwall-logd");
    let section = logd.split("\n[").next().unwrap();
    assert!(
        section.contains("overflow-checks = true"),
        "logd's section: {section}"
    );
    assert!(
        section.contains("strip = true"),
        "a package override does not inherit strip: logd would keep its symbol table: {section}"
    );
    assert!(
        !t.contains("flintwall-connlog]"),
        "the helper's hot path is measured to cost 10 to 15 percent: A-1267 decides"
    );
}

#[test]
fn a_release_build_of_logd_traps_overflow() {
    if cfg!(debug_assertions) {
        return; // a debug build checks anyway: this is for cargo test --release
    }
    let x = std::hint::black_box(u8::MAX);
    assert!(std::panic::catch_unwind(|| x + 1).is_err());
}
