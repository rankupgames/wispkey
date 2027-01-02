use super::{Mode, handle_jsonrpc, tool_error};
use crate::modules::limits::{MAX_REPLY, Page, REQUEST_TIMEOUT};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

fn inventory(name: &str) -> bool {
    matches!(
        name,
        "wispkey_list"
            | "wispkey_signup_profile_list"
            | "wispkey_project_list"
            | "wispkey_relay_list"
    )
}

fn mutation(name: &str) -> bool {
    matches!(
        name,
        "wispkey_set"
            | "wispkey_delete"
            | "wispkey_issue_cert"
            | "wispkey_generate_login"
            | "wispkey_request_browser_fill"
            | "wispkey_relay_http_request"
            | "wispkey_relay_api_request"
            | "wispkey_relay_operation_request"
            | "wispkey_relay_upload_request"
    )
}

pub(super) fn extend(tools: &mut Value) {
    for tool in tools.as_array_mut().expect("tool definitions") {
        let name = tool["name"].as_str().unwrap();
        let write = mutation(name);
        let list = inventory(name);
        let schema = &mut tool["inputSchema"];
        schema["additionalProperties"] = json!(false);
        if write {
            schema["properties"]["dry_run"] = json!({"type":"boolean","description":"Preview argument shape without executing or requesting approval"});
        }
        if list {
            schema["properties"]["offset"] = json!({"type":"integer","minimum":0});
            schema["properties"]["limit"] =
                json!({"type":"integer","minimum":1,"maximum":1000,"default":50});
        }
    }
}

fn has_only(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_none_or(|fields| fields.keys().all(|key| allowed.contains(&key.as_str())))
}

fn valid(schema: &Value, args: &Value) -> bool {
    let Some(fields) = args.as_object() else {
        return false;
    };
    if fields.get("dry_run") == Some(&Value::Bool(true))
        && let Some(required) = schema["required"].as_array()
        && required
            .iter()
            .any(|key| !fields.contains_key(key.as_str().unwrap()))
    {
        return false;
    }
    fields.iter().all(|(key, value)| {
        let Some(field) = schema["properties"].get(key) else {
            return false;
        };
        if field["enum"]
            .as_array()
            .is_some_and(|choices| !choices.contains(value))
        {
            return false;
        }
        match field["type"].as_str() {
            Some("boolean") => value.is_boolean(),
            Some("integer") => value.is_u64(),
            Some("string") => value.is_string(),
            Some("array") => value
                .as_array()
                .is_some_and(|v| v.iter().all(Value::is_string)),
            None => true,
            _ => false,
        }
    })
}

pub(super) async fn call(
    request: &Value,
    line: &str,
    mode: Mode,
    arrived: DateTime<Utc>,
    tools: &Value,
) -> Value {
    let mut response = dispatch(request, line, mode, arrived, tools).await;
    if response["result"]["isError"] == true {
        response["result"]["recovery"] = json!(if mode == Mode::Relay {
            "wispkey cloud relay status"
        } else {
            "wispkey doctor"
        });
    }
    response
}

async fn dispatch(
    request: &Value,
    line: &str,
    mode: Mode,
    arrived: DateTime<Utc>,
    tools: &Value,
) -> Value {
    let name = request["params"]["name"].as_str().unwrap_or("");
    let failure = |message: &str| {
        let result = if mode == Mode::Relay {
            super::relay::relay_error(message, None)
        } else {
            tool_error(message)
        };
        json!({"jsonrpc":"2.0","id":request["id"],"result":result})
    };

    let Some(tool) = tools.as_array().unwrap().iter().find(|t| t["name"] == name) else {
        return failure(if mode == Mode::Relay {
            "tool_unavailable_in_relay_mode"
        } else {
            "unknown tool"
        });
    };
    if !has_only(request, &["id", "jsonrpc", "method", "params"])
        || !has_only(&request["params"], &["name", "arguments", "_meta"])
    {
        return failure("arguments_invalid");
    }
    let mut input = request.clone();
    let args = &mut input["params"]["arguments"];
    if request["params"].get("arguments").is_none() {
        *args = json!({});
    }
    // Certificate callers historically use null for these two omitted options.
    if name == "wispkey_issue_cert"
        && let Some(fields) = args.as_object_mut()
    {
        fields.retain(|key, value| {
            !value.is_null() || !matches!(key.as_str(), "san" | "validity_days")
        });
    }
    if mode == Mode::Local
        && let Some(fields) = args.as_object()
        && let Some(key) = fields.iter().find_map(|(key, value)| {
            let field = tool["inputSchema"]["properties"].get(key)?;
            (value.is_null() && field.get("type").is_some()).then_some(key)
        })
    {
        return failure(&format!("expected a non-null value for {key}"));
    }
    if (mode == Mode::Local || inventory(name) || args.get("dry_run").is_some())
        && !valid(&tool["inputSchema"], args)
    {
        return failure("arguments_invalid");
    }
    let Some(page) = Page::parse(args["offset"].as_u64(), args["limit"].as_u64()) else {
        return failure("arguments_invalid");
    };
    if inventory(name)
        && let Some(fields) = args.as_object_mut()
    {
        fields.remove("offset");
        fields.remove("limit");
    }
    if args.as_object_mut().and_then(|o| o.remove("dry_run")) == Some(Value::Bool(true)) {
        let profile = args.get("profile").is_some();
        if (name == "wispkey_generate_login"
            && (args.get("username").is_some() == profile
                || profile != args.get("profile_revision").is_some()
                || (!profile && args.get("profile_username").is_some())
                || (profile
                    && ["project", "partition", "profile_revision"]
                        .iter()
                        .any(|key| args[key].as_str().is_none_or(str::is_empty)))))
            || (name == "wispkey_issue_cert"
                && args.get("common_name").is_none()
                && args.get("csr").is_none())
            || (name == "wispkey_relay_api_request"
                && args.get("json").is_some()
                && (args["method"] == "GET" || !super::relay::exact_api_body(line)))
            || (name == "wispkey_relay_upload_request"
                && args.get("body_text").is_some() == args.get("body_base64").is_some())
        {
            return failure("arguments_invalid");
        }
        let preview =
            json!({"tool":name,"dry_run":true,"executed":false,"validation":"argument shape only"});
        return json!({"jsonrpc":"2.0","id":request["id"],"result":{"content":[{"type":"text","text":preview.to_string()}]}});
    }
    // Time spent waiting for previous requests is part of this call's budget.
    let elapsed = Utc::now()
        .signed_duration_since(arrived)
        .to_std()
        .unwrap_or_default();
    let remaining = REQUEST_TIMEOUT.saturating_sub(elapsed);
    if remaining.is_zero() {
        return failure("deadline_exceeded_before_execution");
    }
    // A synchronous vault operation may outlive its deadline. Keep its single
    // permit until it actually stops so a retry cannot race that operation.
    static ACTIVE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let Ok(permit) = ACTIVE.try_acquire() else {
        return failure("previous_request_still_running");
    };
    let call = async {
        if mode == Mode::Relay {
            return handle_jsonrpc(&input, line, mode, arrived).await;
        }
        let audit = crate::audit::tools::CURRENT.with(Clone::clone);
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            runtime.block_on(
                crate::audit::tools::CURRENT
                    .scope(audit, handle_jsonrpc(&input, "", mode, arrived)),
            )
        })
        .await
        .unwrap_or_else(|_| Some(failure("tool_failed")))
    };
    let mut reply = match tokio::time::timeout(remaining, call).await {
        Ok(Some(reply)) => reply,
        _ => return failure("deadline_exceeded_check_outcome_before_retry"),
    };
    if inventory(name) && reply["result"]["isError"] != true {
        let text = &mut reply["result"]["content"][0]["text"];
        let Ok(mut body) = serde_json::from_str::<Value>(text.as_str().unwrap_or("")) else {
            return failure("invalid_inventory");
        };
        page.apply(&mut body);
        *text = Value::String(body.to_string());
    }
    if reply.to_string().len() > MAX_REPLY {
        return failure(if mutation(name) {
            "response_too_large_check_outcome_before_retry"
        } else {
            "response_too_large_narrow_query"
        });
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expired_queued_write_never_reaches_the_vault() {
        let mut tools = json!([{"name":"wispkey_delete","inputSchema":{"properties":{"name":{"type":"string"}}}}]);
        extend(&mut tools);
        let request = json!({"id":1,"method":"tools/call","params":{"name":"wispkey_delete","arguments":{"name":"synthetic"}}});
        let result = call(
            &request,
            "",
            Mode::Local,
            Utc::now() - REQUEST_TIMEOUT,
            &tools,
        )
        .await;
        assert_eq!(
            result["result"]["content"][0]["text"],
            "Error: deadline_exceeded_before_execution"
        );
        assert_eq!(result["result"]["recovery"], "wispkey doctor");
    }
}
