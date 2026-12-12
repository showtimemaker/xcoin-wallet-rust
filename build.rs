use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_c_sources(directory: &Path, sources: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };

    let mut entries = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_c_sources(&path, sources);
        } else if path.extension() == Some(OsStr::new("c")) {
            sources.push(path);
        }
    }
}

fn main() {
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let crypto_root = match std::env::var_os("XCOIN_CRYPTO_ROOT") {
        Some(path) => PathBuf::from(path),
        None => manifest_dir.join("./xcoin-crypto"),
    };

    let cmake_file = crypto_root.join("CMakeLists.txt");
    let pq_root = crypto_root.join("src/pqcrypto");
    let include_root = crypto_root.join("include");
    if !cmake_file.is_file() || !pq_root.is_dir() || !include_root.is_dir() {
        panic!(
            "xcoin-wallet-rust requires xcoin-crypto at {} \
             (initialize the submodule or set XCOIN_CRYPTO_ROOT)",
            crypto_root.display()
        );
    }

    println!("cargo:rerun-if-changed={}", crypto_root.display());
    println!("cargo:rerun-if-env-changed=XCOIN_CRYPTO_ROOT");

    let mut build = cc::Build::new();
    build
        .include(&include_root)
        .include(&pq_root)
        .include(pq_root.join("common"))
        .include(pq_root.join("ml-dsa-65"))
        .include(pq_root.join("slh-dsa-sha2-128s"))
        .warnings(false)
        .flag_if_supported("-std=c11");

    build.file(crypto_root.join("src/xcoin_crypto.c"));
    let mut sources = Vec::new();
    collect_c_sources(&pq_root, &mut sources);
    for source in sources {
        build.file(&source);
        println!("cargo:rerun-if-changed={}", source.display());
    }
    build.compile("xcoin_crypto");

    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
    }
}
