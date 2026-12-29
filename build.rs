fn main() {
    // Optimization is independent of distribution. A local --release build
    // must never inherit the installed application's identity.
    println!("cargo:rerun-if-env-changed=WISPKEY_RELEASE_VERSION");
    println!("cargo:rustc-check-cfg=cfg(wispkey_distribution)");
    let packaged = std::path::Path::new(".cargo_vcs_info.json").is_file()
        && std::path::Path::new("Cargo.toml.orig").is_file();
    let release = std::env::var_os("WISPKEY_RELEASE_VERSION").filter(|v| !v.is_empty());
    println!("cargo:rerun-if-env-changed=GITHUB_WORKFLOW_REF");
    if let Some(version) = &release {
        let workflow = std::env::var("GITHUB_WORKFLOW_REF").unwrap_or_default();
        assert!(
            workflow.starts_with("rankupgames/wispkey/.github/workflows/release.yml@"),
            "only the release workflow can select the installed identity"
        );
        assert_eq!(
            version,
            env!("CARGO_PKG_VERSION"),
            "release version mismatch"
        );
    }
    if packaged || release.is_some() {
        println!("cargo:rustc-cfg=wispkey_distribution");
    }
    println!("cargo:rerun-if-changed=src/extensions/browser_host/macos.m");
    println!("cargo:rerun-if-changed=src/extensions/tray/macos_ring_prompt.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build_touch_id();
        cc::Build::new()
            .file("src/extensions/browser_host/macos.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .warnings_into_errors(true)
            .compile("wispkey_macos_consent");
        cc::Build::new()
            .file("src/extensions/tray/macos_ring_prompt.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .warnings_into_errors(true)
            .compile("wispkey_tray_ring_prompt");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    }
}

// Compile the native bridge for Cargo's target, including Intel release builds.
fn build_touch_id() {
    use std::{env, path::PathBuf, process::Command};
    println!("cargo:rerun-if-changed=src/core/touch_id.swift");
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => panic!("unsupported macOS architecture: {other}"),
    };
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = output.join("touch_id.o");
    let xcrun = |args: &[&str]| {
        let result = Command::new("xcrun")
            .args(args)
            .output()
            .expect("Xcode command line tools are required");
        assert!(result.status.success(), "xcrun failed for {args:?}");
        PathBuf::from(String::from_utf8(result.stdout).unwrap().trim())
    };
    let sdk = xcrun(&["--show-sdk-path"]);
    let compiler = xcrun(&["--find", "swiftc"]);
    let toolchain = compiler.parent().unwrap().parent().unwrap();
    let status = Command::new("xcrun")
        .args([
            "swiftc",
            "-parse-as-library",
            "-emit-object",
            "-O",
            "-target",
        ])
        .arg(format!("{arch}-apple-macosx11.0"))
        .arg("-module-cache-path")
        .arg(output.join("swift-cache"))
        .args(["src/core/touch_id.swift", "-o"])
        .arg(&object)
        .status()
        .expect("Swift compiler is required");
    assert!(status.success(), "Touch ID bridge compilation failed");
    // Swift libraries can use @rpath install names on Intel Macs. The SDK
    // search paths below only apply at link time, not when dyld starts the CLI.
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
    for path in [
        sdk.join("usr/lib/swift"),
        toolchain.join("lib/swift/macosx"),
    ] {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    cc::Build::new().object(object).compile("wispkey_touch_id");
}
