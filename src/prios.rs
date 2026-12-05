use http::HeaderMap;
use sfv::{Dictionary, FieldType, ListEntry};

const DEFAULT_URGENCY: u8 = 3;
const MAX_URGENCY: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority {
    pub urgency: u8,
    pub incremental: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            urgency: DEFAULT_URGENCY,
            incremental: true,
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
                    if (0..=i64::from(MAX_URGENCY)).contains(&urgency) {
                        priority.urgency = urgency as u8;
                    }
                }
            }
            if let Some(ListEntry::Item(item)) = dict.get("i") {
                priority.incremental = item.bare_item.as_boolean().unwrap_or(priority.incremental);
            }
        }
        priority
    }

    pub fn transport_priority(self) -> i32 {
        // Keep the default EPS urgency at noq's native priority 0.
        i32::from(DEFAULT_URGENCY) - i32::from(self.urgency.min(MAX_URGENCY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn priority_defaults_to_urgency_three_and_incremental_delivery() {
        let default = Priority {
            urgency: 3,
            incremental: true,
        };
        assert_eq!(Priority::from_headers(&HeaderMap::new()), default);
        assert!(Priority::parse(b"u=2").incremental);
        for value in ["", "u", "u=\"x\"", "i=5"] {
            assert_eq!(Priority::parse(value.as_bytes()), default);
        }
    }

    #[test]
    fn priority_combines_fields_and_honors_explicit_incrementality() {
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
        assert!(!Priority::parse(b"u=2, i=?0").incremental);
    }

    #[test]
    fn maps_eps_urgencies_to_noq_priorities() {
        for (urgency, expected) in [
            (0, 3),
            (1, 2),
            (2, 1),
            (3, 0),
            (4, -1),
            (5, -2),
            (6, -3),
            (7, -4),
            (u8::MAX, -4),
        ] {
            let priority = Priority {
                urgency,
                ..Priority::default()
            };
            assert_eq!(priority.transport_priority(), expected);
        }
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
