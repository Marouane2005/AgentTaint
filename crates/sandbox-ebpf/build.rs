//! Compiles the kernel programs.

use std::env::var;
use std::error::Error;
use std::process::Command;

const SOURCE: &str = "src/bpf/sandbox.bpf.c";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-env-changed=CLANG");
    if var("CARGO_CFG_TARGET_OS")? != "linux" || var("CARGO_CFG_TARGET_ARCH")? != "x86_64" {
        return Ok(());
    }
    let clang = var("CLANG").unwrap_or_else(|_| "clang".into());
    // `-g` adds the type information that fits the programs to other kernels.
    let status = Command::new(&clang)
        .args(["-target", "bpf", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-c", SOURCE])
        // The folder of the checkout would end up in the program.
        .args(["-ffile-compilation-dir=.", "-o"])
        .arg(format!("{}/sandbox.bpf.o", var("OUT_DIR")?))
        .status()
        .map_err(|e| format!("this crate needs clang with the bpf target; {clang}: {e}"))?;
    if !status.success() {
        return Err(format!("{clang} could not compile {SOURCE}").into());
    }
    Ok(())
}
