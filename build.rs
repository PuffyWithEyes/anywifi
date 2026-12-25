fn main() {
    println!("cargo:rerun-if-changed=src/openbsd.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("openbsd") {
        cc::Build::new()
            .file("src/openbsd.c")
            .compile("anywifi_openbsd");
        println!("cargo:rustc-link-lib=util");
    }
}
