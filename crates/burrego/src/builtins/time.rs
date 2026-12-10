use std::sync::LazyLock;

use jiff::{
    Timestamp,
    civil::DateTime,
    tz::{TimeZone, TimeZoneDatabase},
};
use regex::Regex;

use crate::errors::{BurregoError, Result};

// Jiff accepts a broader ISO 8601 grammar. Match the RFC 3339 form that
// Burrego accepts, capturing only the first nine fractional digits.
static RFC3339: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:(?<seconds>[0-9]{2})",
        r"(?:\.(?<fraction>[0-9]{1,9})[0-9]*)?",
        r"(?:[Zz]|(?<sign>[+−-])(?<hours>[01][0-9]|2[0-3]):(?<minutes>[0-5][0-9]))\z",
    ))
    .expect("RFC 3339 pattern is valid")
});

pub fn now_ns(args: &[serde_json::Value]) -> Result<serde_json::Value> {
    if !args.is_empty() {
        return Err(BurregoError::BuiltinError {
            name: "time.now_ns".to_string(),
            message: "wrong number of arguments given".to_string(),
        });
    }
    Ok(serde_json::json!(
        i64::try_from(Timestamp::now().as_nanosecond()).ok()
    ))
}

pub fn parse_rfc3339_ns(args: &[serde_json::Value]) -> Result<serde_json::Value> {
    if args.len() != 1 {
        return Err(BurregoError::BuiltinError {
            name: "time.parse_rfc3339_ns".to_string(),
            message: "wrong number of arguments given".to_string(),
        });
    }

    let value = args[0].as_str().ok_or_else(|| BurregoError::BuiltinError {
        name: "time.parse_rfc3339_ns".to_string(),
        message: "1st parameter is not a string".to_string(),
    })?;

    let invalid_timestamp = |reason: &str| BurregoError::BuiltinError {
        name: "time.parse_rfc3339_ns".to_string(),
        message: format!(": cannot convert {value}: {reason}"),
    };
    let parts = RFC3339
        .captures(value)
        .ok_or_else(|| invalid_timestamp("invalid RFC 3339 syntax"))?;
    let seconds = parts.name("seconds").expect("RFC 3339 requires seconds");
    let civil_end = parts.name("fraction").unwrap_or(seconds).end();
    let civil = value[..civil_end]
        .parse::<DateTime>()
        .map_err(|e| invalid_timestamp(&e.to_string()))?;
    let offset_seconds = match parts.name("sign").map(|sign| sign.as_str()) {
        Some(sign) => {
            let hours: i128 = parts["hours"].parse().expect("offset hours are two digits");
            let minutes: i128 = parts["minutes"]
                .parse()
                .expect("offset minutes are two digits");
            let magnitude = hours * 3600 + minutes * 60;
            if sign == "+" { magnitude } else { -magnitude }
        }
        None => 0,
    };

    // Compute from the civil date so that dates beyond Jiff's Timestamp
    // range can still return null when they don't fit in i64 nanoseconds.
    const EPOCH: DateTime = DateTime::constant(1970, 1, 1, 0, 0, 0, 0);
    let elapsed = civil.duration_since(EPOCH);
    // Jiff clamps :60 to :59. Preserve the previous leap second mapping.
    let leap_second = i128::from(seconds.as_str() == "60");
    let nanoseconds = elapsed.as_nanos() + (leap_second - offset_seconds) * 1_000_000_000;

    Ok(serde_json::json!(i64::try_from(nanoseconds).ok()))
}

pub fn date(args: &[serde_json::Value]) -> Result<serde_json::Value> {
    if args.len() != 1 {
        return Err(BurregoError::BuiltinError {
            name: "time.date".to_string(),
            message: "wrong number of arguments given".to_string(),
        });
    }

    let nanoseconds: i64;
    let mut timezone = TimeZone::UTC;

    match &args[0] {
        serde_json::Value::Number(val) => {
            nanoseconds = val.as_i64().ok_or_else(|| BurregoError::BuiltinError {
                name: "time.date".to_string(),
                message: "1st parameter is not a number".to_string(),
            })?;
        }
        serde_json::Value::Array(val) => {
            if val.len() != 2 {
                return Err(BurregoError::BuiltinError {
                    name: "time.date".to_string(),
                    message: "wrong number of items inside of input array".to_string(),
                });
            }
            nanoseconds = val[0].as_i64().ok_or_else(|| BurregoError::BuiltinError {
                name: "time.date".to_string(),
                message: "1st array item is not a number".to_string(),
            })?;
            let tz_name = val[1].as_str().ok_or_else(|| BurregoError::BuiltinError {
                name: "time.date".to_string(),
                message: "2nd array item is not a string".to_string(),
            })?;
            timezone = if tz_name == "Local" {
                TimeZone::system()
            } else {
                TimeZoneDatabase::bundled().get(tz_name).map_err(|e| {
                    BurregoError::BuiltinError {
                        name: "time.date".to_string(),
                        message: format!("cannot handle given timezone {tz_name}: {e:?}"),
                    }
                })?
            };
        }
        _ => {
            return Err(BurregoError::BuiltinError {
                name: "time.date".to_string(),
                message: "the 1st parameter is neither a number nor an array".to_string(),
            });
        }
    };

    let dt = Timestamp::from_nanosecond(i128::from(nanoseconds))
        .expect("all i64 nanosecond values are in Jiff's timestamp range")
        .to_zoned_datetime(timezone);

    Ok(serde_json::json!([dt.year(), dt.month(), dt.day(),]))
}

#[cfg(test)]
mod test {
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    #[rstest]
    #[case::offset("1970-01-01T01:00:00.123456789+01:00", Some(123_456_789))]
    #[case::long_fraction("1970-01-01t00:00:00.1234567899z", Some(123_456_789))]
    #[case::before_epoch("1969-12-31 23:59:59.999999999Z", Some(-1))]
    #[case::leap_second("1969-12-31T23:59:60.1Z", Some(100_000_000))]
    #[case::unicode_minus("1969-12-31T23:00:00−01:00", Some(0))]
    #[case::minimum("1677-09-21T00:12:43.145224192Z", Some(i64::MIN))]
    #[case::maximum("2262-04-11T23:47:16.854775807Z", Some(i64::MAX))]
    #[case::out_of_range("9999-12-31T23:59:59Z", None)]
    fn test_parse_rfc3339_ns(#[case] input: &str, #[case] expected: Option<i64>) {
        let actual = parse_rfc3339_ns(&[json!(input)]).expect("timestamp is valid");
        assert_eq!(actual, json!(expected));
    }

    #[rstest]
    #[case::missing_seconds("1970-01-01T00:00Z")]
    #[case::short_offset("1970-01-01T00:00:00+00")]
    #[case::zone_annotation("1970-01-01T00:00:00Z[UTC]")]
    #[case::invalid_date("1970-02-30T00:00:00Z")]
    fn rejects_non_rfc3339_timestamps(#[case] input: &str) {
        assert!(parse_rfc3339_ns(&[json!(input)]).is_err());
    }

    #[rstest]
    #[case::without_zone(json!(-1), json!([1969, 12, 31]))]
    #[case::named_zone(json!([0, "US/Pacific"]), json!([1969, 12, 31]))]
    fn date_in_time_zone(#[case] input: serde_json::Value, #[case] expected: serde_json::Value) {
        let actual = date(&[input]).expect("timestamp and time zone are valid");
        assert_eq!(actual, expected);
    }

    #[test]
    fn date_with_local_tz() {
        let local_epoch = Timestamp::UNIX_EPOCH.to_zoned_datetime(TimeZone::system());
        let actual = date(&[json!([0, "Local"])]).expect("local time zone is valid");
        assert_eq!(
            actual,
            json!([local_epoch.year(), local_epoch.month(), local_epoch.day()])
        );
    }
}
