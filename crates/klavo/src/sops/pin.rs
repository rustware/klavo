//! The `sops` release Klavo installs, and the SHA-256 of each platform's file.

use crate::Error;

/// One release file of `sops`.
#[derive(Debug, Clone, Copy)]
pub struct Pin {
    pub version: &'static str,
    pub asset: &'static str,
    pub sha256: &'static str,
}

/// The oldest `sops` Klavo accepts through `KLAVO_SOPS`. sops 3.13.0 and
/// 3.13.1 wrote INI metadata over several lines, which Klavo refuses to read.
pub const MINIMUM: &str = "3.13.2";

const VERSION: &str = "3.13.3";

/// The release file for this computer.
pub fn current() -> Result<Pin, Error> {
    let (asset, sha256) = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        (
            "sops-v3.13.3.darwin.arm64",
            "b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286",
        )
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        (
            "sops-v3.13.3.darwin.amd64",
            "42162d5cef10b74fcf80a045a70e658d7ce6e63d6ea1be6f347e44015714468d",
        )
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        (
            "sops-v3.13.3.linux.amd64",
            "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b",
        )
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        (
            "sops-v3.13.3.linux.arm64",
            "53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77",
        )
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        (
            "sops-v3.13.3.amd64.exe",
            "a4a9a398858fe8b2ef72d9686d930bf7c5cece9be74ad83ac3b53cfdd70e6b1c",
        )
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        (
            "sops-v3.13.3.arm64.exe",
            "7f936a0d08edbeba3eb8f50bad1fe71eba83a140a80dfd17051f3bdb4facb08a",
        )
    } else {
        return Err(Error::SopsUnsupportedPlatform {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        });
    };
    Ok(Pin {
        version: VERSION,
        asset,
        sha256,
    })
}
