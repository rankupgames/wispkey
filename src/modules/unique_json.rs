use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::Value;
// Reject duplicate keys at every level, including unrecognized fields. Parsing
// directly into Value would silently keep the last occurrence.
pub(super) fn parse(raw: &[u8]) -> serde_json::Result<Value> {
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
                            return Err(serde::de::Error::custom("duplicate JSON key"));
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
    serde_json::from_slice::<Unique>(raw).map(|v| v.0)
}
