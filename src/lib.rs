//! FasoHub Laravel Rust port of `laravel/sanctum`.

/// Current crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Metadata describing this FasoHub package and its Laravel PHP reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfo {
    /// Crate name on crates.io.
    pub name: &'static str,
    /// Current semantic version.
    pub version: &'static str,
    /// Original Laravel PHP package being ported.
    pub php_reference: &'static str,
    /// Target Laravel runtime.
    pub target: &'static str,
}

/// Returns static metadata for `fasohub-sanctum`.
#[must_use]
pub const fn info() -> PackageInfo {
    PackageInfo {
        name: "fasohub-sanctum",
        version: VERSION,
        php_reference: "laravel/sanctum",
        target: "laravel-rust",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_expected_package_metadata() {
        let meta = info();
        assert_eq!(meta.name, "fasohub-sanctum");
        assert_eq!(meta.php_reference, "laravel/sanctum");
        assert_eq!(meta.target, "laravel-rust");
        assert_eq!(meta.version, VERSION);
    }
}
