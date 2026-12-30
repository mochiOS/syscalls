use mochios_package_manifest::parse_manifest_checked;

#[test]
fn only_an_application_can_request_the_endpoint() {
    let app = r#"
[package]
id = "org.example.deck"
name = "Deck"
version = "1"
[[binary]]
kind = "application"
path = "/applications/deck.app/deck"
protected_domain = true
"#;
    let parsed = parse_manifest_checked(app).unwrap();
    assert!(parsed.binaries[0].protected_domain);
    for invalid in [app.replace("true", "1"), app.replace("application\"", "service\"")] {
        assert!(parse_manifest_checked(&invalid).is_err());
    }
    let plain = app.replace("protected_domain = true", "");
    assert!(!parse_manifest_checked(&plain).unwrap().binaries[0].protected_domain);
}
