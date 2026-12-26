fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_os == "windows" && (target_arch == "x86" || target_arch == "x86_64") {
        thunk::thunk();
    }

    if cfg!(feature = "android-shared-jni") && target_os == "android" {
        let proto = std::path::Path::new("../../easytier-proto/proto");
        println!("cargo:rerun-if-changed={}", proto.display());
        prost_build::Config::new()
            .btree_map(["."])
            .compile_well_known_types()
            .type_attribute(".", "#[derive(serde::Serialize)]")
            .include_file("legacy_status_schema.rs")
            .compile_protos(&[proto.join("api_manage.proto")], &[proto])?;
    }
    Ok(())
}
