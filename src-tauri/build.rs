#[cfg(feature = "embedded-config")]
mod profile_schema;

fn main() {
    println!("cargo:rerun-if-env-changed=LAPS_EMBED_CONFIG");
    #[cfg(feature = "embedded-config")]
    write_managed_profile();

    tauri_build::build()
}

#[cfg(feature = "embedded-config")]
fn write_managed_profile() {
    use std::io::{Read, Write};
    use zeroize::Zeroizing;

    let out =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"))
            .join("embedded-config.json");
    // Discard only the generated prior profile in this build's OUT_DIR.
    // A failed validation must not leave a stale generated file to embed.
    match std::fs::remove_file(&out) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => panic!("LAPS_EMBED_CONFIG: cannot remove previous generated profile"),
    }

    let profile_path = std::env::var_os("LAPS_EMBED_CONFIG")
        .map(std::path::PathBuf::from)
        .expect("LAPS_EMBED_CONFIG must point to a managed config export");
    println!("cargo:rerun-if-changed={}", profile_path.display());
    let mut json = Zeroizing::new(String::new());
    std::fs::File::open(profile_path)
        .expect("LAPS_EMBED_CONFIG: cannot open profile")
        .take((profile_schema::MAX_PROFILE_BYTES + 1) as u64)
        .read_to_string(&mut json)
        .expect("LAPS_EMBED_CONFIG: cannot read UTF-8 profile");
    let canonical = profile_schema::canonicalize(&json)
        .unwrap_or_else(|error| panic!("LAPS_EMBED_CONFIG: {error}"));
    // The raw JSON is never copied into OUT_DIR, even on validation failure.
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&out)
        .and_then(|mut file| file.write_all(canonical.as_bytes()))
        .expect("LAPS_EMBED_CONFIG: cannot write validated profile");
}
