fn main() {
    println!("cargo:rerun-if-env-changed=MCPPULSE_APPLE_TEAM_ID");

    if std::env::var_os("CARGO_FEATURE_RELEASE_CODESIGN").is_some() {
        let team_id = std::env::var("MCPPULSE_APPLE_TEAM_ID").unwrap_or_else(|_| {
            panic!(
                "feature `release-codesign` requires MCPPULSE_APPLE_TEAM_ID to be set (10 ASCII alphanumeric characters)"
            )
        });
        if team_id.len() != 10 || !team_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            panic!(
                "MCPPULSE_APPLE_TEAM_ID must be exactly 10 ASCII alphanumeric characters, got {:?}",
                team_id
            );
        }
        println!("cargo:rustc-env=MCPPULSE_EMBEDDED_TEAM_ID={team_id}");
    } else {
        println!("cargo:rustc-env=MCPPULSE_EMBEDDED_TEAM_ID=");
    }
}
