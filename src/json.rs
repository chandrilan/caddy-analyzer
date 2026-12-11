//! JSON value adapter backed by serde_json.
//! Keeping the small application-facing enum avoids coupling log analysis to a parser API.
#[derive(Debug, Clone)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Obj(pairs) => pairs.iter().find(|(name, _)| name == key).map(|(_, value)| value),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Num(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn display_string(&self) -> String {
        match self {
            Self::Str(value) => value.clone(),
            Self::Num(value) if value.fract() == 0.0 && value.abs() < 9e15 => {
                format!("{}", *value as i64)
            }
            Self::Num(value) => value.to_string(),
            Self::Bool(value) => value.to_string(),
            _ => String::new(),
        }
    }
}

fn from_value(value: serde_json::Value) -> Json {
    match value {
        serde_json::Value::Null => Json::Null,
        serde_json::Value::Bool(value) => Json::Bool(value),
        serde_json::Value::Number(value) => Json::Num(value.as_f64().unwrap_or(0.0)),
        serde_json::Value::String(value) => Json::Str(value),
        serde_json::Value::Array(values) => {
            Json::Arr(values.into_iter().map(from_value).collect())
        }
        serde_json::Value::Object(values) => Json::Obj(
            values
                .into_iter()
                .map(|(key, value)| (key, from_value(value)))
                .collect(),
        ),
    }
}

fn error_offset(bytes: &[u8], line: usize, column: usize) -> usize {
    if line == 0 {
        return 0;
    }
    let mut offset = 0usize;
    for _ in 1..line {
        match bytes[offset..].iter().position(|byte| *byte == b'\n') {
            Some(next) => offset += next + 1,
            None => return bytes.len(),
        }
    }
    offset.saturating_add(column.saturating_sub(1)).min(bytes.len())
}

/// Return the byte offset for malformed input without accepting trailing garbage.
pub(crate) fn json_parse_diag(bytes: &[u8]) -> Result<(), usize> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .map(|_| ())
        .map_err(|error| error_offset(bytes, error.line(), error.column()))
}

pub(crate) fn json_parse(bytes: &[u8]) -> Result<Json, ()> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .map(from_value)
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_json_number_grammar() {
        for input in [
            br#"{"n":01}"#.as_slice(),
            br#"{"n":1.}"#.as_slice(),
            br#"{"n":-.1}"#.as_slice(),
            br#"{"n":1e}"#.as_slice(),
            br#"{"n":+1}"#.as_slice(),
        ] {
            assert!(json_parse(input).is_err(), "accepted invalid JSON: {input:?}");
        }
    }

    #[test]
    fn rejects_invalid_utf8_and_trailing_values() {
        assert!(json_parse(b"{} trailing").is_err());
        assert!(json_parse(b"{}{}").is_err());
        assert!(json_parse(&[b'"', 0xff, b'"']).is_err());
        assert!(json_parse(b"{} \n\t").is_ok());
    }

    #[test]
    fn reports_an_error_offset_within_the_input() {
        let input = b"{\n  \"ok\": true,\n  \"bad\": }";
        let offset = json_parse_diag(input).unwrap_err();
        assert!(offset < input.len());
        assert!(offset >= input.iter().position(|byte| *byte == b'}').unwrap_or(0));
    }
}
