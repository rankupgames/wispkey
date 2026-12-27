//! The renderer supplies a review target. AppKit owns the confirmation and password.

use std::ffi::{CString, c_char, c_void};

use serde_json::{Value, json};
use wispkey::core::access_ring::AccessRing;
use zeroize::Zeroizing;

use crate::owner_client::failure;

pub(super) struct RingChange {
    params: Value,
    current: AccessRing,
    requested: AccessRing,
}

enum Confirmation {
    Cancelled,
    Approved(Option<Zeroizing<String>>),
}

impl RingChange {
    pub(super) fn parse(params: &mut Value) -> Option<Self> {
        let fields = params.as_object()?;
        if fields.len() != 2 {
            return None;
        }
        let review = fields.get("review")?.as_object()?;
        if review.len() != 6 {
            return None;
        }
        for field in ["id", "name", "project", "project_id", "updated_at"] {
            if review.get(field)?.as_str()?.is_empty() {
                return None;
            }
        }
        let current = match review.get("access_ring")? {
            Value::Null => AccessRing::Restricted,
            value => AccessRing::parse(value.as_str()?)?,
        };
        let requested = AccessRing::parse(fields.get("ring")?.as_str()?)?;
        Some(Self {
            params: params.take(),
            current,
            requested,
        })
    }

    pub(super) fn confirm(self, id: &Value) -> Result<Option<Value>, Value> {
        let review = &self.params["review"];
        let name = review["name"].as_str().expect("validated name");
        let project = review["project"].as_str().expect("validated project");
        let text = format!(
            "Credential: {name:?}\nProject: {project:?}\nAccess ring: {} → {}",
            self.current.as_str(),
            self.requested.as_str()
        );
        let answer = native_confirmation(&text, self.requested < self.current)
            .ok_or_else(|| failure("unavailable", "Could not open access ring confirmation"))?;
        self.owner_request(id, answer)
    }

    fn owner_request(
        mut self,
        id: &Value,
        confirmation: Confirmation,
    ) -> Result<Option<Value>, Value> {
        let Confirmation::Approved(password) = confirmation else {
            return Ok(None);
        };
        if self.requested < self.current {
            let mut password = password.filter(|input| !input.is_empty()).ok_or_else(|| {
                failure(
                    "password_required",
                    "Enter the vault master password to change this ring",
                )
            })?;
            self.params["password"] = Value::String(std::mem::take(&mut *password));
        }
        let mut request = json!({"id":id, "method":"set_access_ring"});
        request["params"] = self.params;
        Ok(Some(request))
    }
}

unsafe extern "C" {
    fn wispkey_confirm_access_ring(
        text: *const c_char,
        needs_password: bool,
        context: *mut c_void,
        receive_password: extern "C" fn(*mut c_void, *const u8, usize),
    ) -> i32;
}

fn native_confirmation(text: &str, needs_password: bool) -> Option<Confirmation> {
    extern "C" fn receive_password(context: *mut c_void, bytes: *const u8, length: usize) {
        if bytes.is_null() || length > isize::MAX as usize {
            return;
        }
        // SAFETY: AppKit keeps the UTF-8 bytes alive during this callback.
        // The context points to the caller's exclusive output for the modal call.
        let (bytes, password) = unsafe {
            (
                std::slice::from_raw_parts(bytes, length),
                &mut *context.cast::<Option<Zeroizing<String>>>(),
            )
        };
        *password = std::str::from_utf8(bytes)
            .ok()
            .map(|value| Zeroizing::new(value.to_owned()));
    }

    let text = CString::new(text).ok()?;
    let mut password: Option<Zeroizing<String>> = None;
    // SAFETY: The input and context outlive the synchronous AppKit call.
    // The callback never escapes it.
    let decision = unsafe {
        wispkey_confirm_access_ring(
            text.as_ptr(),
            needs_password,
            (&mut password as *mut Option<Zeroizing<String>>).cast(),
            receive_password,
        )
    };
    match decision {
        0 => Some(Confirmation::Cancelled),
        1 => Some(Confirmation::Approved(password)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change() -> Value {
        json!({"review":{
            "id":"fixture-id", "name":"fixture", "project":"fixture-project",
            "project_id":"fixture-project-id", "updated_at":"2026-01-01T00:00:00Z",
            "access_ring":"critical"
        }, "ring":"restricted"})
    }

    #[test]
    fn renderer_cannot_supply_a_password() {
        let mut params = change();
        params["password"] = json!("fixture-password");
        assert!(RingChange::parse(&mut params).is_none());
        let mut params = change();
        params["review"]["password"] = json!("fixture-password");
        assert!(RingChange::parse(&mut params).is_none());
    }

    #[test]
    fn cancelled_or_empty_confirmation_produces_no_owner_request() {
        let id = json!("test");
        let review = || RingChange::parse(&mut change()).unwrap();
        assert!(
            review()
                .owner_request(&id, Confirmation::Cancelled)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            review()
                .owner_request(
                    &id,
                    Confirmation::Approved(Some(Zeroizing::new(String::new())))
                )
                .unwrap_err()["error"]["code"],
            "password_required"
        );
        let request = review()
            .owner_request(
                &id,
                Confirmation::Approved(Some(Zeroizing::new("fixture-password".into()))),
            )
            .unwrap()
            .unwrap();
        assert_eq!(request["method"], "set_access_ring");
        assert_eq!(request["params"]["review"], change()["review"]);
        assert_eq!(request["params"]["ring"], "restricted");
        assert_eq!(request["params"]["password"], "fixture-password");
    }
}
