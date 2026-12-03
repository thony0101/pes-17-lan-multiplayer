// Windows: embed the UAC manifest (run as administrator: firewall rules) into pes17_lan.exe.
fn main() {
    println!("cargo:rerun-if-changed=res/app.rc");
    println!("cargo:rerun-if-changed=res/app.manifest");
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("windows") {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("app_res.o");
    let windres = std::env::var("WINDRES").unwrap_or_else(|_| {
        "x86_64-w64-mingw32-windres".into() // llvm-mingw on PATH, or set WINDRES
    });
    let st = std::process::Command::new(windres)
        .args(["--input", "res/app.rc", "--output-format=coff", "--output"])
        .arg(&out)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("windres");
    assert!(st.success(), "windres failed");
    println!("cargo:rustc-link-arg-bin=pes17_lan={}", out.display());
}
