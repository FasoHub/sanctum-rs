use fasohub_sanctum::info;

#[test]
fn exposes_public_package_info() {
    let meta = info();
    assert_eq!(meta.name, "fasohub-sanctum");
    assert_eq!(meta.target, "laravel-rust");
}
