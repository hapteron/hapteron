//! Compiles `test.c` against `hapteron.h` and runs it.

use std::{env, path::Path, process::Command};

fn run(command: &mut Command) -> String {
    let out = command.output().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{command:?}:\n{text}");
    text
}

#[test]
fn c_program() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = here.join("../../bindings/c");
    let deps = env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let library = ["libhapteron_c.a", "../libhapteron_c.a"].map(|n| deps.join(n));
    let library = library.iter().find(|p| p.exists()).expect("the library is built together with its tests");
    let program = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-c");
    let strict = ["-Wall", "-Wextra", "-Werror", "-pedantic"];
    let mut cc = Command::new("cc");
    cc.args(["-std=c11", "-g"]).args(strict).arg("-I").arg(&header).arg("-o").arg(&program);
    cc.arg(here.join("tests/test.c")).arg(library);
    if cfg!(target_os = "macos") {
        cc.args(["-framework", "Security", "-framework", "CoreFoundation"]);
        cc.args(["-arch", if cfg!(target_arch = "aarch64") { "arm64" } else { "x86_64" }]);
    } else {
        cc.args(["-lpthread", "-ldl", "-lm"]);
    }
    run(&mut cc);
    assert_eq!(run(&mut Command::new(&program)), "fine\n");
    // The header is also for C++.
    run(Command::new("c++")
        .args(["-std=c++17", "-fsyntax-only", "-x", "c++"])
        .args(strict)
        .arg(header.join("hapteron.h")));
}
