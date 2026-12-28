use mochios_package_manifest::parse_manifest_checked;

const DRIVER: &str = r#"
[package]
id = "org.example.storage"
name = "Storage"
version = "1"
[[binary]]
kind = "driver"
path = "/system/bin/drivers/storage/block.driver/block.driver"
driver_class = "block"
api_version = 2
match_bus = "domain"
match_class = "block"
match_protocol = "org.mochios.block"
match_protocol_major = 1
provides = ["storage.block.v1"]
requires = ["ipc.client", "ipc.server"]
"#;

#[test]
fn domain_driver_keeps_protocol_and_api_versions_separate() {
    let manifest = parse_manifest_checked(DRIVER).unwrap();
    let binary = &manifest.binaries[0];
    assert_eq!(binary.api_version, Some(2));
    assert_eq!(binary.match_protocol.as_deref(), Some("org.mochios.block"));
    assert_eq!(binary.match_protocol_major, Some(1));
    assert_eq!(binary.provides, ["storage.block.v1"]);
}

#[test]
fn incomplete_or_ambiguous_domain_declarations_are_rejected() {
    for invalid in [
        DRIVER.replace("api_version = 2", "api_version = 1"),
        DRIVER.replace("major = 1", "major = 0"),
        DRIVER.replace("domain", "pci"),
        DRIVER.replace("org.mochios.block", ""),
        DRIVER.replace("storage.block.v1", "a\", \"a"),
        DRIVER.replace("kind = \"driver\"", "kind = \"service\""),
    ] {
        assert!(parse_manifest_checked(&invalid).is_err(), "{invalid}");
    }
}
