use std::env;
use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=LIBUSB_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_LIBDIR");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_SYSROOT_DIR");

    if let Some(directory) = env::var_os("LIBUSB_LIB_DIR") {
        let directory = Path::new(&directory);
        assert!(
            directory.is_absolute() && directory.is_dir(),
            "LIBUSB_LIB_DIR must be an existing absolute library directory"
        );
        println!("cargo:rustc-link-search=native={}", directory.display());
        return;
    }

    // Linux normally searches the system library directories already. Homebrew
    // libraries are outside the macOS linker's default search path.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    assert_eq!(
        env::var("HOST").ok(),
        env::var("TARGET").ok(),
        "For cross-compilation, set LIBUSB_LIB_DIR to the target libusb directory"
    );
    let pkg_config = env::var_os("PKG_CONFIG").unwrap_or_else(|| "pkg-config".into());
    let output = Command::new(pkg_config)
        .args(["--variable=libdir", "libusb-1.0"])
        .output()
        .expect("pkg-config is required on macOS: brew install libusb pkg-config");
    assert!(
        output.status.success(),
        "libusb-1.0 was not found by pkg-config: brew install libusb pkg-config\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let directory = String::from_utf8(output.stdout).expect("libusb library path must be UTF-8");
    let directory = directory.trim();
    assert!(
        Path::new(directory).is_absolute() && Path::new(directory).is_dir(),
        "pkg-config returned an invalid libusb library directory: {directory:?}"
    );
    println!("cargo:rustc-link-search=native={directory}");
}
