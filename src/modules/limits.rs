// Shared inventory bounds. Only paginate collections, never individual secrets or exports.
use serde_json::{Value, json};
pub(crate) const MAX_REPLY: usize = 64 * 1024;
pub(crate) const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(360);

#[derive(Clone, Copy)]
pub(crate) struct Page {
    pub offset: usize,
    pub limit: usize,
}

impl Page {
    pub fn parse(offset: Option<u64>, limit: Option<u64>) -> Option<Self> {
        let limit = limit.unwrap_or(50);
        if !(1..=1000).contains(&limit) {
            return None;
        }
        Some(Self {
            offset: usize::try_from(offset.unwrap_or(0)).ok()?,
            limit: limit as usize,
        })
    }

    pub fn apply(self, body: &mut Value) {
        // Relay inventories contain both credentials and operations. Treat the
        // two arrays as a single ordered page without changing their wire keys.
        let (mut skip, mut left, mut total) = (self.offset, self.limit, 0);
        for key in [
            "credentials",
            "operations",
            "projects",
            "partitions",
            "profiles",
        ] {
            if let Some(items) = body.get_mut(key).and_then(Value::as_array_mut) {
                total += items.len();
                let dropped = skip.min(items.len());
                items.drain(..dropped);
                skip -= dropped;
                items.truncate(left);
                left -= items.len();
            }
        }
        let count = self.limit - left;
        if let Some(field) = body.get_mut("count") {
            *field = json!(count);
        }
        let end = self.offset.saturating_add(count);
        if self.offset != 0 || end < total {
            body["total"] = json!(total);
            body["next_offset"] = if end < total { json!(end) } else { Value::Null };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_page_can_span_both_arrays() {
        let source = json!({"credentials":["one","two"],"operations":["three","four"]});
        let mut middle = source.clone();
        Page {
            offset: 1,
            limit: 2,
        }
        .apply(&mut middle);
        assert_eq!(
            middle,
            json!({"credentials":["two"],"operations":["three"],"total":4,"next_offset":3})
        );
        let mut last = source;
        Page {
            offset: 3,
            limit: 2,
        }
        .apply(&mut last);
        assert_eq!(
            last,
            json!({"credentials":[],"operations":["four"],"total":4,"next_offset":null})
        );
    }

    #[test]
    fn default_page_preserves_inventory_shape_and_reports_remaining_rows() {
        let mut body = json!({"projects":(0..2000).collect::<Vec<_>>(), "count":2000});
        Page::parse(None, None).unwrap().apply(&mut body);
        assert_eq!(body["projects"].as_array().unwrap().len(), 50);
        assert_eq!(body["count"], 50);
        assert_eq!(body["total"], 2000);
        assert_eq!(body["next_offset"], 50);
        assert!(body.get("credentials").is_none());
        assert!(Page::parse(None, Some(0)).is_none());
        assert!(Page::parse(None, Some(1001)).is_none());
    }
}
