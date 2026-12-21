use super::{Finding, Report};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(super) fn render(report: &Report) -> Value {
    let (gaps, leaks): (Vec<&Finding>, Vec<&Finding>) = report
        .findings
        .iter()
        .partition(|finding| finding.reason.is_some());
    let rules: BTreeSet<&str> = leaks.iter().map(|finding| finding.kind.as_ref()).collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "WispKey",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
            }},
            "invocations": [{
                "executionSuccessful": report.not_evaluated == 0,
                "toolExecutionNotifications": gaps.iter().map(|gap| json!({
                    "level": "error",
                    "message": {"text": format!("Not evaluated: {}", gap.reason.unwrap_or_default())},
                    "locations": locations(gap),
                })).collect::<Vec<_>>(),
            }],
            "results": leaks.iter().map(|leak| json!({
                "ruleId": leak.kind,
                "level": "error",
                "message": {"text": format!("Supported secret pattern: {}", leak.kind)},
                "locations": locations(leak),
                "partialFingerprints": {"wispkeyFindingId/v1": leak.id},
                "properties": {"commit": leak.commit, "file": leak.file},
            })).collect::<Vec<_>>(),
        }],
    })
}

fn locations(finding: &Finding) -> Vec<Value> {
    let Some(path) = &finding.path else {
        return Vec::new();
    };
    let uri = path
        .split('/')
        .map(|part| urlencoding::encode(part))
        .collect::<Vec<_>>()
        .join("/");
    let mut location = json!({"artifactLocation": {"uri": uri}});
    if let Some(line) = finding.line {
        location["region"] = json!({"startLine": line});
    }
    vec![json!({"physicalLocation": location})]
}
