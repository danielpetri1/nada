use http::HeaderMap;
use sfv::{Dictionary, FieldType, ListEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority {
    pub urgency: u8,
    pub incremental: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

impl Priority {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let mut values = headers.get_all("priority").iter();
        let Some(first) = values.next() else {
            return Self::default();
        };
        let Some(second) = values.next() else {
            return Self::parse(first.as_bytes());
        };

        // A structured dictionary can be split across multiple field lines.
        let mut field = first.as_bytes().to_vec();
        for value in std::iter::once(second).chain(values) {
            field.extend_from_slice(b",");
            field.extend_from_slice(value.as_bytes());
        }
        Self::parse(&field)
    }

    fn parse(field: &[u8]) -> Self {
        let mut priority = Self::default();
        if let Ok(dict) = Dictionary::parse(sfv::Parser::new(field)) {
            if let Some(ListEntry::Item(item)) = dict.get("u") {
                if let Some(urgency) = item.bare_item.as_integer().map(i64::from) {
                    if (0..=7).contains(&urgency) {
                        priority.urgency = urgency as u8;
                    }
                }
            }
            if let Some(ListEntry::Item(item)) = dict.get("i") {
                priority.incremental = item.bare_item.as_boolean().unwrap_or_default();
            }
        }
        priority
    }

    pub fn transport_priority(self) -> i32 {
        // HTTP favors smaller urgencies. noq favors larger priorities.
        3 - i32::from(self.urgency)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn priority_uses_rfc_defaults() {
        assert_eq!(
            Priority::from_headers(&HeaderMap::new()),
            Priority::default()
        );
        for value in ["", "u", "u=\"x\"", "i=5"] {
            assert_eq!(Priority::parse(value.as_bytes()), Priority::default());
        }
    }

    #[test]
    fn priority_combines_fields_and_maps_urgency_to_transport_order() {
        let mut headers = HeaderMap::new();
        headers.append("priority", HeaderValue::from_static("u=0"));
        headers.append("priority", HeaderValue::from_static("i"));
        let priority = Priority::from_headers(&headers);
        assert_eq!(
            priority,
            Priority {
                urgency: 0,
                incremental: true
            }
        );
        assert!(priority.transport_priority() > Priority::default().transport_priority());
        assert!(
            Priority::default().transport_priority() > Priority::parse(b"u=7").transport_priority()
        );
        assert!(!Priority::parse(b"u=2, i=?0").incremental);
    }

    #[test]
    fn ignores_out_of_range_urgency_and_preserves_incremental() {
        for value in [b"u=-1, i".as_slice(), b"u=8, i"] {
            assert_eq!(
                Priority::parse(value),
                Priority {
                    urgency: 3,
                    incremental: true
                }
            );
        }
    }
}
