//! A reviewed login export never becomes a generic secret or a rewrite target.
use std::io::Cursor;

use super::*;
use crate::core::{ExistingLoginInput, parse_https_origin};
use serde_json::Value;

#[derive(Clone, Default, Serialize)]
pub struct LoginReport {
    pub records: usize,
    pub skipped: usize,
    pub attachments: usize,
    pub extra_origins: usize,
    pub otp: usize,
    pub passkeys: usize,
    pub other_fields: usize,
}

pub(super) fn parse(
    bytes: &[u8],
    archive: bool,
    environment: &str,
    items: &mut Vec<PlannedItem>,
) -> Result<LoginReport> {
    let mut report = LoginReport::default();
    if archive {
        report.archive(bytes, environment, items)?;
    } else {
        report.csv(bytes, environment, items)?;
    }
    if report.records == 0 {
        return Err(ImportError::InvalidInput);
    }
    report.skipped = report.records - items.len();
    Ok(report)
}

struct Record<'a> {
    title: &'a str,
    url: &'a str,
    username: &'a str,
    password: &'a str,
    tags: Vec<&'a str>,
}

impl LoginReport {
    fn count(&mut self) -> Result<()> {
        if self.records >= MAX_ITEMS {
            return Err(ImportError::LimitExceeded);
        }
        self.records += 1;
        Ok(())
    }

    fn stage(
        &mut self,
        row: Record<'_>,
        environment: &str,
        items: &mut Vec<PlannedItem>,
    ) -> Result<()> {
        let Ok(origin) = parse_https_origin(row.url) else {
            return Ok(());
        };
        if validate_scope(row.title).is_err()
            || row.title != row.title.trim()
            || origin.len() > 300
            || row.url.chars().any(char::is_control)
            || row.tags.len() > 64
            || row
                .tags
                .iter()
                .any(|tag| tag.trim() != *tag || tag.contains(',') || validate_scope(tag).is_err())
        {
            return Ok(());
        }
        let Ok(login) = ExistingLoginInput::new(row.username.into(), row.password.into()) else {
            return Ok(());
        };
        let value =
            Zeroizing::new(serde_json::to_string(&login).map_err(|_| ImportError::InvalidInput)?);
        items.push(PlannedItem {
            metadata: ImportItem {
                id: Uuid::new_v4().to_string(),
                key: row.title.into(),
                name: row.title.into(),
                source: format!("Record {}", self.records),
                environment: environment.into(),
                credential_type: "website_login",
                conflict: "new",
                tokenizable: false,
                hosts: vec![origin.clone()],
            },
            value,
            login: Some(LoginScope {
                origin,
                tags: row.tags.join(","),
            }),
            source: 0,
            range: None,
        });
        Ok(())
    }

    fn unsupported(&mut self, name: &str) {
        match name.to_ascii_lowercase().as_str() {
            "otp"
            | "totp"
            | "otpauth"
            | "otp_auth"
            | "one-time password"
            | "one-time password (otp)" => self.otp += 1,
            "passkey" | "passkeys" | "passkeyfields" => self.passkeys += 1,
            "file" | "files" | "attachment" | "attachments" | "documentattributes" => {
                self.attachments += 1
            }
            "url2" | "urls" | "additional websites" => self.extra_origins += 1,
            _ => self.other_fields += 1,
        }
    }

    fn csv(&mut self, bytes: &[u8], env: &str, items: &mut Vec<PlannedItem>) -> Result<()> {
        let text = std::str::from_utf8(bytes).map_err(invalid)?;
        check_content(text)?;
        check_quotes(text.trim_start_matches('\u{feff}'))?;
        let mut input = csv::Reader::from_reader(bytes);
        let mut columns = HashMap::new();
        for (i, header) in input.headers().map_err(invalid)?.iter().enumerate() {
            let mut name = header.trim().to_ascii_lowercase();
            name = match name.as_str() {
                "name" => "title".into(),
                "website" => "url".into(),
                _ => name,
            };
            if name.is_empty() || columns.insert(name, i).is_some() {
                return Err(ImportError::InvalidInput);
            }
        }
        for required in ["title", "url", "username", "password"] {
            if !columns.contains_key(required) {
                return Err(ImportError::InvalidInput);
            }
        }
        for result in input.records() {
            let row = result.map_err(invalid)?;
            self.count()?;
            for (name, &index) in &columns {
                if !matches!(
                    name.as_str(),
                    "title" | "url" | "username" | "password" | "tags" | "type" | "archived"
                ) && !row[index].is_empty()
                {
                    self.unsupported(name);
                }
            }
            let field = |key: &str| columns.get(key).map(|&index| &row[index]).unwrap_or("");
            if !matches!(field("type").to_ascii_lowercase().as_str(), "" | "login")
                || !matches!(
                    field("archived").to_ascii_lowercase().as_str(),
                    "" | "false" | "0" | "no"
                )
            {
                continue;
            }
            let tags = if field("tags").is_empty() {
                vec![]
            } else {
                field("tags").split(';').collect()
            };
            self.stage(
                Record {
                    title: field("title"),
                    url: field("url"),
                    username: field("username"),
                    password: field("password"),
                    tags,
                },
                env,
                items,
            )?;
        }
        Ok(())
    }

    fn archive(&mut self, bytes: &[u8], env: &str, items: &mut Vec<PlannedItem>) -> Result<()> {
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(invalid)?;
        if zip.len() > MAX_FILES {
            return Err(ImportError::LimitExceeded);
        }
        zip.validate_header_consistency().map_err(invalid)?;
        let mut data = None;
        let mut version = None;
        let mut remaining = MAX_TOTAL_BYTES;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).map_err(invalid)?;
            if entry.encrypted() || entry.is_symlink() || entry.enclosed_name().is_none() {
                return Err(ImportError::InvalidInput);
            }
            let size = usize::try_from(entry.size()).map_err(invalid)?;
            remaining = remaining
                .checked_sub(size)
                .ok_or(ImportError::LimitExceeded)?;
            // Never extract an entry or interpret a path as a local file.
            let name = std::str::from_utf8(entry.name_raw()).map_err(invalid)?;
            match name {
                "files/" if entry.is_dir() && size == 0 => continue,
                "export.data" | "export.attributes" if entry.is_file() => {}
                _ if entry.is_file()
                    && name.strip_prefix("files/").is_some_and(|leaf| {
                        !matches!(leaf, "" | "." | "..") && !leaf.contains(['/', '\\', ':', '\0'])
                    }) =>
                {
                    self.attachments += 1;
                    continue;
                }
                _ => return Err(ImportError::InvalidInput),
            }
            let attributes = name == "export.attributes";
            let mut raw = Zeroizing::new(Vec::new());
            (&mut entry)
                .take(size as u64 + 1)
                .read_to_end(&mut raw)
                .map_err(invalid)?;
            if raw.len() != size {
                return Err(ImportError::InvalidInput);
            }
            let root = json(&raw)?;
            if attributes {
                version = root.get("version").and_then(Value::as_u64);
            } else {
                data = Some(root);
            }
        }
        if version != Some(3) {
            return Err(ImportError::InvalidInput);
        }
        let data = data.ok_or(ImportError::InvalidInput)?;
        for account in array(&data, "accounts")? {
            for vault in array(account, "vaults")? {
                for item in array(vault, "items")? {
                    self.count()?;
                    self.item(item, env, items)?;
                }
            }
        }
        Ok(())
    }

    fn item(&mut self, item: &Value, env: &str, items: &mut Vec<PlannedItem>) -> Result<()> {
        let overview = &item["overview"];
        let details = &item["details"];
        if let Some(fields) = details.as_object() {
            for (name, value) in fields {
                if !matches!(name.as_str(), "password" | "loginFields" | "sections")
                    && !matches!(value, Value::Null)
                    && value != ""
                    && !value.as_array().is_some_and(Vec::is_empty)
                {
                    self.unsupported(name);
                }
            }
        }
        if let Some(sections) = details.get("sections") {
            for section in sections.as_array().ok_or(ImportError::InvalidInput)? {
                for field in array(section, "fields")? {
                    if let Some(fields) = field["value"].as_object() {
                        for name in fields.keys() {
                            self.unsupported(name);
                        }
                    } else {
                        self.other_fields += 1;
                    }
                }
            }
        }
        if item["categoryUuid"] != "001" || item["state"] != "active" {
            return Ok(());
        }
        let mut username = None;
        let mut password = details
            .get("password")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let mut designated_password = false;
        let Some(fields) = details.get("loginFields") else {
            return Ok(());
        };
        for field in fields.as_array().ok_or(ImportError::InvalidInput)? {
            let value = field["value"].as_str().ok_or(ImportError::InvalidInput)?;
            match field["designation"].as_str() {
                Some("username") if username.is_none() => username = Some(value),
                Some("password") if !designated_password => {
                    designated_password = true;
                    if !value.is_empty() {
                        if password.is_some_and(|p| p != value) {
                            return Err(ImportError::InvalidInput);
                        }
                        password = Some(value);
                    }
                }
                Some("username" | "password") => return Err(ImportError::InvalidInput),
                _ if !value.is_empty() => self.other_fields += 1,
                _ => {}
            }
        }
        let url = overview["url"].as_str().unwrap_or("");
        if let Some(urls) = overview.get("urls") {
            for extra in urls.as_array().ok_or(ImportError::InvalidInput)? {
                if extra["url"] != url {
                    self.extra_origins += 1;
                }
            }
        }
        let mut tags = Vec::new();
        if let Some(values) = overview.get("tags") {
            for tag in values.as_array().ok_or(ImportError::InvalidInput)? {
                tags.push(tag.as_str().ok_or(ImportError::InvalidInput)?);
            }
        }
        self.stage(
            Record {
                title: overview["title"].as_str().unwrap_or(""),
                url,
                username: username.unwrap_or(""),
                password: password.unwrap_or(""),
                tags,
            },
            env,
            items,
        )
    }
}

// csv::Reader deliberately accepts unterminated or misplaced quotes. Reject
// them before they can silently join two records or truncate a password.
fn check_quotes(text: &str) -> Result<()> {
    enum Field {
        Start,
        Bare,
        Quoted,
        EndQuote,
    }
    let mut state = Field::Start;
    for byte in text.bytes() {
        state = match (state, byte) {
            (Field::Quoted, b'"') => Field::EndQuote,
            (Field::Quoted, _) => Field::Quoted,
            (_, b',' | b'\r' | b'\n') => Field::Start,
            (Field::Start | Field::EndQuote, b'"') => Field::Quoted,
            (Field::Bare, b'"') | (Field::EndQuote, _) => return Err(ImportError::InvalidInput),
            _ => Field::Bare,
        }
    }
    if matches!(state, Field::Quoted) {
        return Err(ImportError::InvalidInput);
    }
    Ok(())
}

fn array<'a>(parent: &'a Value, key: &str) -> Result<&'a [Value]> {
    parent
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or(ImportError::InvalidInput)
}

fn invalid<T>(_: T) -> ImportError {
    ImportError::InvalidInput
}

// Reject duplicate keys at every level, including unrecognized fields. Parsing
// directly into Value would silently keep the last occurrence.
fn json(raw: &[u8]) -> Result<Value> {
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Tree;
            impl<'de> Visitor<'de> for Tree {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("JSON with unique keys")
                }
                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut fields: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut object = serde_json::Map::new();
                    while let Some(key) = fields.next_key::<String>()? {
                        if object.contains_key(&key) {
                            return Err(serde::de::Error::custom("duplicate export key"));
                        }
                        object.insert(key, fields.next_value::<Unique>()?.0);
                    }
                    Ok(Unique(Value::Object(object)))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut values: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut array = Vec::new();
                    while let Some(value) = values.next_element::<Unique>()? {
                        array.push(value.0);
                    }
                    Ok(Unique(Value::Array(array)))
                }
                fn visit_unit<E>(self) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_str<E>(self, v: &str) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_bool<E>(self, v: bool) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_u64<E>(self, v: u64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_i64<E>(self, v: i64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_f64<E>(self, v: f64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
            }
            d.deserialize_any(Tree)
        }
    }
    serde_json::from_slice::<Unique>(raw)
        .map(|v| v.0)
        .map_err(invalid)
}
