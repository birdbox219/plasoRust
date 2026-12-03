//! Rust-accelerated Plaso EventDataTimeliner core (exact dfdatetime parity).

use pyo3::prelude::*;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

const FILETIME_TO_POSIX_100NS: i128 = 116_444_736_000_000_000;
const WEBKIT_TO_POSIX_US: i128 = 11_644_473_600_000_000;
const COCOA_TO_POSIX_SECS: i128 = -978_307_200; // subtracted => +978_307_200
const TIME_DESCRIPTION_NOT_A_TIME: &str = "Not a time";

/// Rounds `num / den` (`den > 0`) using `ROUND_HALF_UP` (ties away from zero),
/// matching Python `decimal.Decimal.quantize(1, rounding=decimal.ROUND_HALF_UP)`.
#[inline]
pub fn div_round_half_up(num: i128, den: i128) -> i128 {
    debug_assert!(den > 0);
    if num >= 0 {
        (num + den / 2) / den
    } else {
        -((-num + den / 2) / den)
    }
}

/// Result of attempting to convert a serialized `DateTimeValues` JSON object
/// into `(plaso_timestamp_us, normalized_date_time_json)` in Rust.
pub enum FastTimestampResult {
    /// Successfully computed exact `(timestamp_i64, serialized_date_time_json)`.
    Converted(i64, String),
    /// Cannot handle on the fast path (exotic class, `is_delta`, non-UTC local time,
    /// invalid/out-of-bounds value, etc.) — fall back to Python `EventDataTimeliner`.
    Fallback,
}

/// Exact days since 1970-01-01 (proleptic Gregorian calendar, Howard Hinnant).
#[inline]
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[inline]
fn seconds_from_ymdhms(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i128> {
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    let days = days_from_civil(year, month, day)? as i128;
    Some(days * 86_400 + (hour as i128) * 3_600 + (minute as i128) * 60 + (second as i128))
}

fn extract_i64_slice(arr: &[Value], expected_len: usize) -> Option<[i64; 8]> {
    if arr.len() != expected_len || expected_len > 8 {
        return None;
    }
    let mut out = [0i64; 8];
    for (i, v) in arr.iter().enumerate() {
        out[i] = v.as_i64()?;
    }
    Some(out)
}

/// Convert a JSON `DateTimeValues` object to a Plaso microsecond timestamp.
///
/// `allow_utc_local_time`: true only when the effective timezone for this event
/// is guaranteed to be UTC (no `preferred_time_zone` override or it is UTC, and
/// no non-UTC system configuration timezone for this stream).
pub fn convert_datetime_json(
    dt_obj: &Map<String, Value>,
    allow_utc_local_time: bool,
) -> FastTimestampResult {
    if dt_obj.get("__type__").and_then(Value::as_str) != Some("DateTimeValues") {
        return FastTimestampResult::Fallback;
    }

    if dt_obj
        .get("is_delta")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return FastTimestampResult::Fallback;
    }

    let is_local_time = dt_obj
        .get("is_local_time")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if is_local_time {
        let has_hint = dt_obj
            .get("time_zone_hint")
            .and_then(Value::as_str)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if has_hint || !allow_utc_local_time {
            return FastTimestampResult::Fallback;
        }
    }

    let class_name = match dt_obj.get("__class_name__").and_then(Value::as_str) {
        Some(c) => c,
        None => return FastTimestampResult::Fallback,
    };

    let tz_offset_min: i128 = match dt_obj.get("time_zone_offset") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(v) => v as i128,
            None => return FastTimestampResult::Fallback,
        },
        _ => return FastTimestampResult::Fallback,
    };

    let ts_us_i128: i128 = match class_name {
        "NotSet" => 0,
        "Filetime" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_u64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            let num_100ns = ts - FILETIME_TO_POSIX_100NS - tz_offset_min * 600_000_000;
            div_round_half_up(num_100ns, 10)
        }
        "PosixTime" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_i64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            (ts - tz_offset_min * 60) * 1_000_000
        }
        "PosixTimeInMilliseconds" | "JavaTime" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_i64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            ts * 1_000 - tz_offset_min * 60_000_000
        }
        "PosixTimeInMicroseconds" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_i64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            ts - tz_offset_min * 60_000_000
        }
        "PosixTimeInNanoseconds" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_i64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            let num_ns = ts - tz_offset_min * 60_000_000_000;
            div_round_half_up(num_ns, 1_000)
        }
        "WebKitTime" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_i64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            ts - WEBKIT_TO_POSIX_US - tz_offset_min * 60_000_000
        }
        "CocoaTime" => {
            let ts = match dt_obj.get("timestamp").and_then(|v| v.as_i64()) {
                Some(v) => v as i128,
                None => return FastTimestampResult::Fallback,
            };
            (ts - COCOA_TO_POSIX_SECS - tz_offset_min * 60) * 1_000_000
        }
        "TimeElements" => {
            let arr = match dt_obj.get("time_elements_tuple").and_then(Value::as_array) {
                Some(a) => a,
                None => return FastTimestampResult::Fallback,
            };
            let e = match extract_i64_slice(arr, 6) {
                Some(v) => v,
                None => return FastTimestampResult::Fallback,
            };
            let secs = match seconds_from_ymdhms(e[0], e[1], e[2], e[3], e[4], e[5]) {
                Some(s) => s,
                None => return FastTimestampResult::Fallback,
            };
            (secs - tz_offset_min * 60) * 1_000_000
        }
        "TimeElementsInMilliseconds" => {
            let arr = match dt_obj.get("time_elements_tuple").and_then(Value::as_array) {
                Some(a) => a,
                None => return FastTimestampResult::Fallback,
            };
            let e = match extract_i64_slice(arr, 7) {
                Some(v) => v,
                None => return FastTimestampResult::Fallback,
            };
            if !(0..=999).contains(&e[6]) {
                return FastTimestampResult::Fallback;
            }
            let secs = match seconds_from_ymdhms(e[0], e[1], e[2], e[3], e[4], e[5]) {
                Some(s) => s,
                None => return FastTimestampResult::Fallback,
            };
            (secs - tz_offset_min * 60) * 1_000_000 + (e[6] as i128) * 1_000
        }
        "TimeElementsInMicroseconds" => {
            let arr = match dt_obj.get("time_elements_tuple").and_then(Value::as_array) {
                Some(a) => a,
                None => return FastTimestampResult::Fallback,
            };
            let e = match extract_i64_slice(arr, 7) {
                Some(v) => v,
                None => return FastTimestampResult::Fallback,
            };
            if !(0..=999_999).contains(&e[6]) {
                return FastTimestampResult::Fallback;
            }
            let secs = match seconds_from_ymdhms(e[0], e[1], e[2], e[3], e[4], e[5]) {
                Some(s) => s,
                None => return FastTimestampResult::Fallback,
            };
            (secs - tz_offset_min * 60) * 1_000_000 + (e[6] as i128)
        }
        "TimeElementsInNanoseconds" => {
            let arr = match dt_obj.get("time_elements_tuple").and_then(Value::as_array) {
                Some(a) => a,
                None => return FastTimestampResult::Fallback,
            };
            let e = match extract_i64_slice(arr, 7) {
                Some(v) => v,
                None => return FastTimestampResult::Fallback,
            };
            if !(0..=999_999_999).contains(&e[6]) {
                return FastTimestampResult::Fallback;
            }
            let secs = match seconds_from_ymdhms(e[0], e[1], e[2], e[3], e[4], e[5]) {
                Some(s) => s,
                None => return FastTimestampResult::Fallback,
            };
            let total_ns = (secs - tz_offset_min * 60) * 1_000_000_000 + (e[6] as i128);
            div_round_half_up(total_ns, 1_000)
        }
        "Systemtime" => {
            let arr = match dt_obj.get("system_time_tuple").and_then(Value::as_array) {
                Some(a) => a,
                None => return FastTimestampResult::Fallback,
            };
            let e = match extract_i64_slice(arr, 8) {
                Some(v) => v,
                None => return FastTimestampResult::Fallback,
            };
            // [year, month, day_of_week, day_of_month, hours, minutes, seconds, milliseconds]
            if !(0..=999).contains(&e[7]) {
                return FastTimestampResult::Fallback;
            }
            let secs = match seconds_from_ymdhms(e[0], e[1], e[3], e[4], e[5], e[6]) {
                Some(s) => s,
                None => return FastTimestampResult::Fallback,
            };
            (secs - tz_offset_min * 60) * 1_000_000 + (e[7] as i128) * 1_000
        }
        "FATDateTime" => {
            let fat = match dt_obj.get("fat_date_time").and_then(|v| v.as_u64()) {
                Some(v) if v <= u32::MAX as u64 => v as u32,
                _ => return FastTimestampResult::Fallback,
            };
            let day = (fat & 0x1F) as i64;
            let month = ((fat >> 5) & 0x0F) as i64;
            let year = 1980 + (((fat >> 9) & 0x7F) as i64);
            let second = (((fat >> 16) & 0x1F) * 2) as i64;
            let minute = ((fat >> 21) & 0x3F) as i64;
            let hour = ((fat >> 27) & 0x1F) as i64;
            let secs = match seconds_from_ymdhms(year, month, day, hour, minute, second) {
                Some(s) => s,
                None => return FastTimestampResult::Fallback,
            };
            (secs - tz_offset_min * 60) * 1_000_000
        }
        _ => return FastTimestampResult::Fallback,
    };

    if ts_us_i128 < (i64::MIN as i128) || ts_us_i128 > (i64::MAX as i128) {
        return FastTimestampResult::Fallback;
    }

    // Match Plaso's EventDataTimeliner: if `is_local_time` was True (and TZ is UTC),
    // `date_time.is_local_time` is cleared to False (omitted from serialized JSON).
    let json_str = if is_local_time {
        let mut cloned = dt_obj.clone();
        cloned.remove("is_local_time");
        match serde_json::to_string(&Value::Object(cloned)) {
            Ok(s) => s,
            Err(_) => return FastTimestampResult::Fallback,
        }
    } else {
        match serde_json::to_string(&Value::Object(dt_obj.clone())) {
            Ok(s) => s,
            Err(_) => return FastTimestampResult::Fallback,
        }
    };

    FastTimestampResult::Converted(ts_us_i128 as i64, json_str)
}

/// Generated event row ready for direct insertion into SQLite `event` table.
#[derive(Debug, Clone)]
pub struct GeneratedEventRow {
    pub event_data_identifier: String,
    pub date_time_json: String,
    pub timestamp: i64,
    pub timestamp_desc: String,
}

/// Outcome of timelining a single `EventData` JSON object in Rust.
pub enum TimelineEventDataResult {
    /// Fully timelined in Rust: emitted events + `(data_type, parser_name)`.
    Handled {
        events: Vec<GeneratedEventRow>,
        data_type: String,
        parser_name: Option<String>,
    },
    /// Must be processed by Python `EventDataTimeliner` (corrupted/recovered tags,
    /// warnings, non-UTC local time, `is_delta`, exotic `DateTimeValues`, etc.).
    Fallback,
}

/// Rust-side Timeliner mapping table loaded from `timeliner.yaml`.
#[pyclass]
#[derive(Clone, Default)]
pub struct RustTimelinerConfig {
    pub attribute_mappings: HashMap<String, Vec<(String, String)>>,
    pub place_holder_events: HashSet<String>,
    pub default_utc_local_time: bool,
}

#[pymethods]
impl RustTimelinerConfig {
    #[new]
    #[pyo3(signature = (attribute_mappings, place_holder_events, default_utc_local_time=true))]
    pub fn new(
        attribute_mappings: HashMap<String, Vec<(String, String)>>,
        place_holder_events: HashSet<String>,
        default_utc_local_time: bool,
    ) -> Self {
        Self {
            attribute_mappings,
            place_holder_events,
            default_utc_local_time,
        }
    }

    pub fn set_default_utc_local_time(&mut self, value: bool) {
        self.default_utc_local_time = value;
    }
}

impl RustTimelinerConfig {
    /// Attempt to timeline a parsed `EventData` JSON object directly in Rust.
    pub fn timeline_event_data_json(
        &self,
        event_data_rowid: i64,
        obj: &Map<String, Value>,
        allow_utc_local_time: bool,
    ) -> TimelineEventDataResult {
        let data_type = match obj.get("data_type").and_then(Value::as_str) {
            Some(dt) => dt,
            None => return TimelineEventDataResult::Fallback,
        };

        let mappings = self.attribute_mappings.get(data_type);
        let is_placeholder = self.place_holder_events.contains(data_type);

        if mappings.is_none() && !is_placeholder {
            return TimelineEventDataResult::Handled {
                events: Vec::new(),
                data_type: data_type.to_owned(),
                parser_name: None,
            };
        }

        // Corrupted or recovered containers create EventTag rows; defer to Python.
        if obj
            .get("_corrupted")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || obj
                .get("_recovered")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return TimelineEventDataResult::Fallback;
        }

        let parser_name = obj
            .get("_parser_chain")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|chain| chain.rsplit('/').next().unwrap_or(chain).to_owned());

        let event_data_identifier = format!("event_data.{}", event_data_rowid);
        let mut generated = Vec::new();

        if let Some(attr_list) = mappings {
            for (attr_name, time_desc) in attr_list {
                let val = match obj.get(attr_name) {
                    None | Some(Value::Null) => continue,
                    Some(v) => v,
                };

                match val {
                    Value::Object(dt_map) => {
                        match convert_datetime_json(dt_map, allow_utc_local_time) {
                            FastTimestampResult::Converted(ts, dt_json) => {
                                generated.push(GeneratedEventRow {
                                    event_data_identifier: event_data_identifier.clone(),
                                    date_time_json: dt_json,
                                    timestamp: ts,
                                    timestamp_desc: time_desc.clone(),
                                });
                            }
                            FastTimestampResult::Fallback => {
                                return TimelineEventDataResult::Fallback;
                            }
                        }
                    }
                    Value::Array(arr) => {
                        if arr.is_empty() {
                            continue;
                        }
                        for elem in arr {
                            match elem {
                                Value::Object(dt_map) => {
                                    match convert_datetime_json(dt_map, allow_utc_local_time) {
                                        FastTimestampResult::Converted(ts, dt_json) => {
                                            generated.push(GeneratedEventRow {
                                                event_data_identifier: event_data_identifier
                                                    .clone(),
                                                date_time_json: dt_json,
                                                timestamp: ts,
                                                timestamp_desc: time_desc.clone(),
                                            });
                                        }
                                        FastTimestampResult::Fallback => {
                                            return TimelineEventDataResult::Fallback;
                                        }
                                    }
                                }
                                _ => return TimelineEventDataResult::Fallback,
                            }
                        }
                    }
                    // Empty string / False treated as falsy (`or []`) in Python timeliner
                    Value::String(s) if s.is_empty() => continue,
                    Value::Bool(false) => continue,
                    _ => return TimelineEventDataResult::Fallback,
                }
            }
        }

        if generated.is_empty() && is_placeholder {
            generated.push(GeneratedEventRow {
                event_data_identifier,
                date_time_json: r#"{"__class_name__":"NotSet","__type__":"DateTimeValues"}"#
                    .to_owned(),
                timestamp: 0,
                timestamp_desc: TIME_DESCRIPTION_NOT_A_TIME.to_owned(),
            });
        }

        TimelineEventDataResult::Handled {
            events: generated,
            data_type: data_type.to_owned(),
            parser_name,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_div_round_half_up() {
        assert_eq!(div_round_half_up(15, 10), 2);
        assert_eq!(div_round_half_up(14, 10), 1);
        assert_eq!(div_round_half_up(-15, 10), -2);
        assert_eq!(div_round_half_up(-14, 10), -1);
        assert_eq!(div_round_half_up(500, 1000), 1);
        assert_eq!(div_round_half_up(499, 1000), 0);
        assert_eq!(div_round_half_up(-500, 1000), -1);
    }

    #[test]
    fn test_filetime_conversion_exact() {
        let obj: Map<String, Value> = serde_json::from_value(json!({
            "__class_name__": "Filetime",
            "__type__": "DateTimeValues",
            "timestamp": 129780136266093750u64
        }))
        .unwrap();
        match convert_datetime_json(&obj, true) {
            FastTimestampResult::Converted(ts, _) => {
                assert_eq!(ts, 1333540026609375);
            }
            FastTimestampResult::Fallback => panic!("expected conversion"),
        }
    }

    #[test]
    fn test_posix_ns_and_webkit_exact() {
        let ns_obj: Map<String, Value> = serde_json::from_value(json!({
            "__class_name__": "PosixTimeInNanoseconds",
            "__type__": "DateTimeValues",
            "timestamp": 1796332060000000500i64
        }))
        .unwrap();
        match convert_datetime_json(&ns_obj, true) {
            FastTimestampResult::Converted(ts, _) => {
                assert_eq!(ts, 1796332060000001);
            }
            FastTimestampResult::Fallback => panic!("expected conversion"),
        }

        let wk_obj: Map<String, Value> = serde_json::from_value(json!({
            "__class_name__": "WebKitTime",
            "__type__": "DateTimeValues",
            "timestamp": 13161017332037692i64
        }))
        .unwrap();
        match convert_datetime_json(&wk_obj, true) {
            FastTimestampResult::Converted(ts, _) => {
                assert_eq!(ts, 1516543732037692);
            }
            FastTimestampResult::Fallback => panic!("expected conversion"),
        }
    }

    #[test]
    fn test_delta_and_local_time_with_hint_fallback() {
        let delta_obj: Map<String, Value> = serde_json::from_value(json!({
            "__class_name__": "PosixTime",
            "__type__": "DateTimeValues",
            "timestamp": 100,
            "is_delta": true
        }))
        .unwrap();
        assert!(matches!(
            convert_datetime_json(&delta_obj, true),
            FastTimestampResult::Fallback
        ));

        let local_hint: Map<String, Value> = serde_json::from_value(json!({
            "__class_name__": "PosixTime",
            "__type__": "DateTimeValues",
            "timestamp": 100,
            "is_local_time": true,
            "time_zone_hint": "EST"
        }))
        .unwrap();
        assert!(matches!(
            convert_datetime_json(&local_hint, true),
            FastTimestampResult::Fallback
        ));
    }
}
