fn main() {
    // Managed rollout profile: validate and copy the exported config into
    // OUT_DIR so embedded.rs can include_str! it. Without the feature the
    // environment variable is deliberately ignored.
    println!("cargo:rerun-if-env-changed=LAPS_EMBED_CONFIG");
    if std::env::var_os("CARGO_FEATURE_EMBEDDED_CONFIG").is_some() {
        let profile_path = std::env::var_os("LAPS_EMBED_CONFIG").unwrap_or_else(|| {
            panic!(
                "LAPS_EMBED_CONFIG must point to a kmaruda-laps config export when building with --features embedded-config"
            )
        });
        let profile_path = std::path::PathBuf::from(profile_path);
        println!("cargo:rerun-if-changed={}", profile_path.display());
        let json = std::fs::read_to_string(&profile_path).unwrap_or_else(|error| {
            panic!(
                "LAPS_EMBED_CONFIG: cannot read {}: {error}",
                profile_path.display()
            )
        });
        let value: serde_json::Value =
            serde_json::from_str(&json).expect("LAPS_EMBED_CONFIG: invalid JSON");
        assert_eq!(
            value["format"], "kmaruda-laps/config",
            "LAPS_EMBED_CONFIG: expected a kmaruda-laps config export"
        );
        let out =
            std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"))
                .join("embedded-config.json");
        std::fs::write(out, json).expect("LAPS_EMBED_CONFIG: cannot write embedded profile");
    }

    tauri_build::build()
}
