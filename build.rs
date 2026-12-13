fn main() {
    println!("cargo:rerun-if-changed=app.manifest");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_manifest_file("app.manifest");
        if let Err(err) = res.compile() {
            panic!("Failed to embed Windows manifest: {err}");
        }
    }
}
