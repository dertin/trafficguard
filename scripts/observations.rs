// Test-only. Persist the original observation before a failing assertion
// unwinds. A second execution cannot overwrite the first one.
pub fn compare<T: std::fmt::Debug + PartialEq>(
    id: &str,
    test: &str,
    profile: &str,
    scenario: &str,
    expected: T,
    observed: T,
) {
    if let Some(root) = std::env::var_os("TG_EVIDENCE") {
        let file =
            std::fs::File::create_new(std::path::Path::new(&root).join(format!("{id}.json")))
                .expect("duplicate or inaccessible observation");
        let report = serde_json::json!({
            "run":std::env::var("RUN_ID").unwrap(),
            "id":id,"test":test,"profile":profile,"scenario":scenario,
            "expected":format!("{expected:?}"),"observed":format!("{observed:?}"),
            "passed":expected==observed
        });
        serde_json::to_writer(file, &report).unwrap();
    }
    assert_eq!(expected, observed, "{id} {scenario}");
}
