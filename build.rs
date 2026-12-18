// Die Version kommt in CI aus WINCACHE_VERSION (z. B. 0.1.57), lokal aus Cargo.toml.
fn main() {
    println!("cargo:rerun-if-env-changed=WINCACHE_VERSION");
    let v = std::env::var("WINCACHE_VERSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    println!("cargo:rustc-env=WINCACHE_BUILD_VERSION={}", v.trim());
}
