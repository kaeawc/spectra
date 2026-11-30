//! PostgreSQL types a sample shows the way pgx's `Rows.Values` does, read from their binary
//! form: Go JSON-encodes the Go value pgx decodes them to, so a uuid is a `[16]byte` (an array
//! of 16 numbers), an interval is `pgtype.Interval`'s fields, an inet is a `netip.Prefix`
//! string and a range is `pgtype.Range[any]`'s fields.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::Value;
use super::value::rfc3339_nano_utc;

type BoxError = Box<dyn std::error::Error + Sync + Send>;

/// Microseconds from the Unix epoch to PostgreSQL's (2000-01-01).
const PG_EPOCH_MICROS: i64 = 946_684_800_000_000;
const PG_EPOCH_SECONDS: i64 = PG_EPOCH_MICROS / 1_000_000;

/// The kind of a range's elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Element {
    Int4,
    Int8,
    Numeric,
    Date,
    Timestamp,
}

/// The types [`decode`] reads.
pub(crate) fn supported(t: &tokio_postgres::types::Type) -> bool {
    use tokio_postgres::types::Type;
    matches!(
        *t,
        Type::UUID
            | Type::INTERVAL
            | Type::INET
            | Type::CIDR
            | Type::INT4_RANGE
            | Type::INT8_RANGE
            | Type::NUM_RANGE
            | Type::DATE_RANGE
            | Type::TS_RANGE
            | Type::TSTZ_RANGE
    )
}

/// A value of `t` (one of [`supported`]) from its binary form.
pub(crate) fn decode(t: &tokio_postgres::types::Type, raw: &[u8]) -> Result<Value, BoxError> {
    use tokio_postgres::types::Type;
    Ok(Value::Json(match *t {
        Type::UUID => uuid(raw)?,
        Type::INTERVAL => interval(raw)?,
        Type::INET | Type::CIDR => inet(raw)?,
        Type::INT4_RANGE => range(raw, Element::Int4)?,
        Type::INT8_RANGE => range(raw, Element::Int8)?,
        Type::NUM_RANGE => range(raw, Element::Numeric)?,
        Type::DATE_RANGE => range(raw, Element::Date)?,
        Type::TS_RANGE | Type::TSTZ_RANGE => range(raw, Element::Timestamp)?,
        _ => return Err(format!("unsupported type {t}").into()),
    }))
}

fn array<const N: usize>(raw: &[u8]) -> Result<[u8; N], BoxError> {
    raw.try_into().map_err(|_| format!("invalid length {} (want {N})", raw.len()).into())
}

/// `[16]byte` as `encoding/json` writes it.
fn uuid(raw: &[u8]) -> Result<String, BoxError> {
    let bytes = array::<16>(raw)?;
    let list: Vec<String> = bytes.iter().map(u8::to_string).collect();
    Ok(format!("[{}]", list.join(",")))
}

/// `pgtype.Interval`: microseconds, then days, then months on the wire.
fn interval(raw: &[u8]) -> Result<String, BoxError> {
    let b = array::<16>(raw)?;
    let micros = i64::from_be_bytes(b[..8].try_into()?);
    let days = i32::from_be_bytes(b[8..12].try_into()?);
    let months = i32::from_be_bytes(b[12..].try_into()?);
    Ok(format!("{{\"Microseconds\":{micros},\"Days\":{days},\"Months\":{months},\"Valid\":true}}"))
}

/// `netip.Prefix` as its JSON string: the address and the mask length, always.
fn inet(raw: &[u8]) -> Result<String, BoxError> {
    // Family (2 is IPv4, 3 is IPv6), mask bits, a cidr flag, the address length, the address.
    let [family, bits, _, len, addr @ ..] = raw else { return Err("inet value too short".into()) };
    if usize::from(*len) != addr.len() {
        return Err(format!("invalid length for inet: {}", addr.len()).into());
    }
    let text = match (*family, addr) {
        (2, [a, b, c, d]) => format!("{}/{bits}", Ipv4Addr::new(*a, *b, *c, *d)),
        (3, a) if a.len() == 16 => {
            let a: [u8; 16] = a.try_into()?;
            format!("{}/{bits}", Ipv6Addr::from(a))
        }
        _ => return Err(format!("invalid address family {family}").into()),
    };
    Ok(format!("\"{text}\""))
}

const EMPTY: u8 = 0x01;
const LOWER_INCLUSIVE: u8 = 0x02;
const UPPER_INCLUSIVE: u8 = 0x04;
const LOWER_INFINITE: u8 = 0x08;
const UPPER_INFINITE: u8 = 0x10;

/// `pgtype.Range[any]`: the bounds (null when there is none), their kinds as the byte values of
/// `i`, `e`, `U` and `E`, and `Valid`.
fn range(raw: &[u8], element: Element) -> Result<String, BoxError> {
    let (&flags, mut rest) = raw.split_first().ok_or("range value too short")?;
    let (mut lower, mut upper) = ("null".to_string(), "null".to_string());
    let (lower_type, upper_type) = if flags & EMPTY != 0 {
        (b'E', b'E')
    } else {
        let mut bound = |infinite: bool| -> Result<String, BoxError> {
            if infinite {
                return Ok("null".into());
            }
            let (len, tail) = rest.split_first_chunk::<4>().ok_or("range bound too short")?;
            let len = usize::try_from(i32::from_be_bytes(*len)).map_err(|_| "range bound has a negative length")?;
            let (value, tail) = tail.split_at_checked(len).ok_or("range bound too short")?;
            rest = tail;
            element_json(element, value)
        };
        lower = bound(flags & LOWER_INFINITE != 0)?;
        upper = bound(flags & UPPER_INFINITE != 0)?;
        let kind = |infinite: bool, inclusive: bool| match (infinite, inclusive) {
            (true, _) => b'U',
            (false, true) => b'i',
            (false, false) => b'e',
        };
        (kind(flags & LOWER_INFINITE != 0, flags & LOWER_INCLUSIVE != 0), kind(flags & UPPER_INFINITE != 0, flags & UPPER_INCLUSIVE != 0))
    };
    Ok(format!("{{\"Lower\":{lower},\"Upper\":{upper},\"LowerType\":{lower_type},\"UpperType\":{upper_type},\"Valid\":true}}"))
}

/// A range bound as the value `RangeCodec` decodes it to: numbers for the integers and numeric,
/// RFC 3339 for dates and timestamps (UTC; pgx hands a `timestamptz` bound out in the local
/// zone, which is UTC wherever the host is).
fn element_json(element: Element, raw: &[u8]) -> Result<String, BoxError> {
    Ok(match element {
        Element::Int4 => i32::from_be_bytes(array(raw)?).to_string(),
        Element::Int8 => i64::from_be_bytes(array(raw)?).to_string(),
        Element::Numeric => numeric_json(&numeric_text(raw)?),
        Element::Date => match date(i32::from_be_bytes(array(raw)?))? {
            Value::Time(ts) => format!("\"{}\"", rfc3339_nano_utc(ts)),
            v => json_of(&v),
        },
        Element::Timestamp => match timestamp(i64::from_be_bytes(array(raw)?))? {
            Value::Time(ts) => format!("\"{}\"", rfc3339_nano_utc(ts)),
            v => json_of(&v),
        },
    })
}

fn json_of(v: &Value) -> String {
    match v {
        Value::Json(j) => j.clone(),
        _ => "null".into(),
    }
}

/// A `date` from its day count. `infinity` and `-infinity` are pgx's `InfinityModifier`, which
/// `encoding/json` writes as the number 1 or -1.
pub(crate) fn date(days: i32) -> Result<Value, BoxError> {
    Ok(match days {
        i32::MAX => Value::Json("1".into()),
        i32::MIN => Value::Json("-1".into()),
        days => Value::Time(jiff::Timestamp::from_second(i64::from(days) * 86_400 + PG_EPOCH_SECONDS)?),
    })
}

/// A `timestamp` or `timestamptz` from microseconds since 2000-01-01; the infinities as in
/// [`date`].
pub(crate) fn timestamp(micros: i64) -> Result<Value, BoxError> {
    Ok(match micros {
        i64::MAX => Value::Json("1".into()),
        i64::MIN => Value::Json("-1".into()),
        micros => Value::Time(jiff::Timestamp::from_microsecond(micros.saturating_add(PG_EPOCH_MICROS))?),
    })
}

/// pgx's `Numeric.MarshalJSON`: the number, or `"NaN"`/`"Infinity"` quoted.
pub(crate) fn numeric_json(text: &str) -> String {
    if text.parse::<f64>().is_ok_and(f64::is_finite) { text.to_string() } else { format!("\"{text}\"") }
}

/// A binary `numeric` as the decimal text the server prints: base-10000 digits, the weight of
/// the first, the sign and the display scale.
pub(crate) fn numeric_text(raw: &[u8]) -> Result<String, BoxError> {
    let [n0, n1, w0, w1, s0, s1, d0, d1, digits @ ..] = raw else { return Err("numeric value too short".into()) };
    let count = usize::from(u16::from_be_bytes([*n0, *n1]));
    let weight = i32::from(i16::from_be_bytes([*w0, *w1]));
    let sign = u16::from_be_bytes([*s0, *s1]);
    let scale = usize::from(u16::from_be_bytes([*d0, *d1]));
    match sign {
        0xC000 => return Ok("NaN".into()),
        0xD000 => return Ok("Infinity".into()),
        0xF000 => return Ok("-Infinity".into()),
        0x0000 | 0x4000 => {}
        _ => return Err(format!("invalid numeric sign {sign:#06x}").into()),
    }
    if digits.len() != count * 2 {
        return Err("invalid numeric length".into());
    }
    // The digit group of weight `x` (0 is the units group, -1 the first after the point).
    let group = |x: i32| -> u16 {
        usize::try_from(weight - x).ok().and_then(|i| digits.get(i * 2..i * 2 + 2)).map_or(0, |d| u16::from_be_bytes([d[0], d[1]]))
    };
    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }
    if weight < 0 {
        out.push('0');
    } else {
        for x in (0..=weight).rev() {
            let g = group(x);
            if x == weight { out.push_str(&g.to_string()) } else { out.push_str(&format!("{g:04}")) }
        }
    }
    if scale > 0 {
        let mut frac = String::new();
        let mut x = -1;
        while frac.len() < scale {
            frac.push_str(&format!("{:04}", group(x)));
            x -= 1;
        }
        frac.truncate(scale);
        out.push('.');
        out.push_str(&frac);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use tokio_postgres::types::Type;

    use super::*;

    fn json(t: &Type, raw: &[u8]) -> String {
        match decode(t, raw).expect("decode") {
            Value::Json(j) => j,
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn uuid_is_sixteen_numbers_as_go_prints_it() {
        let raw: Vec<u8> = (0..16).map(|i| if i == 15 { 255 } else { i * 3 }).collect();
        assert_eq!(json(&Type::UUID, &raw), "[0,3,6,9,12,15,18,21,24,27,30,33,36,39,42,255]");
        assert!(decode(&Type::UUID, &[0; 15]).is_err());
    }

    #[test]
    fn interval_is_the_pgtype_struct() {
        // 1 year 2 months 3 days 01:02:03.5, then a negative one.
        let mut raw = (3_723_500_000i64).to_be_bytes().to_vec();
        raw.extend_from_slice(&3i32.to_be_bytes());
        raw.extend_from_slice(&14i32.to_be_bytes());
        assert_eq!(json(&Type::INTERVAL, &raw), r#"{"Microseconds":3723500000,"Days":3,"Months":14,"Valid":true}"#);
        let mut raw = (-1i64).to_be_bytes().to_vec();
        raw.extend_from_slice(&(-2i32).to_be_bytes());
        raw.extend_from_slice(&(-3i32).to_be_bytes());
        assert_eq!(json(&Type::INTERVAL, &raw), r#"{"Microseconds":-1,"Days":-2,"Months":-3,"Valid":true}"#);
    }

    #[test]
    fn inet_and_cidr_are_prefix_strings() {
        assert_eq!(json(&Type::INET, &[2, 32, 0, 4, 10, 0, 0, 1]), r#""10.0.0.1/32""#);
        assert_eq!(json(&Type::INET, &[2, 24, 0, 4, 192, 168, 1, 77]), r#""192.168.1.77/24""#);
        assert_eq!(json(&Type::CIDR, &[2, 8, 1, 4, 10, 0, 0, 0]), r#""10.0.0.0/8""#);
        let mut v6 = vec![3, 64, 1, 16, 0x20, 0x01, 0x0d, 0xb8];
        v6.extend_from_slice(&[0; 12]);
        assert_eq!(json(&Type::CIDR, &v6), r#""2001:db8::/64""#);
        assert!(decode(&Type::INET, &[2, 32, 0, 4, 10, 0]).is_err());
    }

    fn bound(raw: &[u8]) -> Vec<u8> {
        let mut out = (raw.len() as i32).to_be_bytes().to_vec();
        out.extend_from_slice(raw);
        out
    }

    #[test]
    fn int_ranges_keep_their_bound_kinds() {
        // [1,10)
        let mut raw = vec![LOWER_INCLUSIVE];
        raw.extend(bound(&1i32.to_be_bytes()));
        raw.extend(bound(&10i32.to_be_bytes()));
        assert_eq!(json(&Type::INT4_RANGE, &raw), r#"{"Lower":1,"Upper":10,"LowerType":105,"UpperType":101,"Valid":true}"#);
        // (,5] on int8: an unbounded lower side is null with kind U.
        let mut raw = vec![LOWER_INFINITE | UPPER_INCLUSIVE];
        raw.extend(bound(&5i64.to_be_bytes()));
        assert_eq!(json(&Type::INT8_RANGE, &raw), r#"{"Lower":null,"Upper":5,"LowerType":85,"UpperType":105,"Valid":true}"#);
        // empty
        assert_eq!(json(&Type::INT4_RANGE, &[EMPTY]), r#"{"Lower":null,"Upper":null,"LowerType":69,"UpperType":69,"Valid":true}"#);
    }

    #[test]
    fn date_and_timestamp_ranges_are_rfc3339_utc() {
        // [2024-01-01,2024-01-05): days from 2000-01-01.
        let mut raw = vec![LOWER_INCLUSIVE];
        raw.extend(bound(&8766i32.to_be_bytes()));
        raw.extend(bound(&8770i32.to_be_bytes()));
        assert_eq!(
            json(&Type::DATE_RANGE, &raw),
            r#"{"Lower":"2024-01-01T00:00:00Z","Upper":"2024-01-05T00:00:00Z","LowerType":105,"UpperType":101,"Valid":true}"#
        );
        // [2000-01-01 00:00:01.5,) as microseconds from the PostgreSQL epoch.
        let mut raw = vec![LOWER_INCLUSIVE | UPPER_INFINITE];
        raw.extend(bound(&1_500_000i64.to_be_bytes()));
        for t in [Type::TS_RANGE, Type::TSTZ_RANGE] {
            assert_eq!(json(&t, &raw), r#"{"Lower":"2000-01-01T00:00:01.5Z","Upper":null,"LowerType":105,"UpperType":85,"Valid":true}"#);
        }
    }

    #[test]
    fn infinite_dates_and_timestamps_are_pgx_infinity_modifiers() {
        // [2024-01-01,infinity) and (-infinity,2000-01-01 00:00:01].
        let mut raw = vec![LOWER_INCLUSIVE];
        raw.extend(bound(&8766i32.to_be_bytes()));
        raw.extend(bound(&i32::MAX.to_be_bytes()));
        assert_eq!(
            json(&Type::DATE_RANGE, &raw),
            r#"{"Lower":"2024-01-01T00:00:00Z","Upper":1,"LowerType":105,"UpperType":101,"Valid":true}"#
        );
        let mut raw = vec![UPPER_INCLUSIVE];
        raw.extend(bound(&i64::MIN.to_be_bytes()));
        raw.extend(bound(&1_000_000i64.to_be_bytes()));
        for t in [Type::TS_RANGE, Type::TSTZ_RANGE] {
            assert_eq!(json(&t, &raw), r#"{"Lower":-1,"Upper":"2000-01-01T00:00:01Z","LowerType":101,"UpperType":105,"Valid":true}"#);
        }
        // The same modifiers for a bare date, timestamp and timestamptz.
        assert_eq!(date(i32::MIN).expect("date"), Value::Json("-1".into()));
        assert_eq!(timestamp(i64::MAX).expect("timestamp"), Value::Json("1".into()));
        assert!(matches!(timestamp(0).expect("timestamp"), Value::Time(_)));
    }

    #[test]
    fn numeric_text_follows_the_server() {
        // digits, weight, sign, scale
        let n = |digits: &[u16], weight: i16, sign: u16, scale: u16| {
            let mut raw = (digits.len() as u16).to_be_bytes().to_vec();
            raw.extend_from_slice(&weight.to_be_bytes());
            raw.extend_from_slice(&sign.to_be_bytes());
            raw.extend_from_slice(&scale.to_be_bytes());
            for d in digits {
                raw.extend_from_slice(&d.to_be_bytes());
            }
            numeric_text(&raw).expect("numeric")
        };
        assert_eq!(n(&[12, 5000], 0, 0, 2), "12.50");
        assert_eq!(n(&[1, 2345, 6789], 1, 0, 4), "12345.6789");
        assert_eq!(n(&[1234], -2, 0, 8), "0.00001234");
        assert_eq!(n(&[12, 5000], 0, 0x4000, 2), "-12.50");
        assert_eq!(n(&[], 0, 0, 0), "0");
        assert_eq!(n(&[1], -1, 0, 4), "0.0001");
        assert_eq!(n(&[5000], -1, 0, 4), "0.5000");
        assert_eq!(n(&[1, 0], 1, 0, 0), "10000");
        assert_eq!(n(&[], 0, 0xC000, 0), "NaN");
        assert_eq!(numeric_json("12.50"), "12.50");
        assert_eq!(numeric_json("NaN"), "\"NaN\"");
        assert_eq!(numeric_json("-Infinity"), "\"-Infinity\"");
    }

    #[test]
    fn numeric_ranges_are_numbers() {
        // [1.5,2.25) as numeric(*,2) bounds.
        let num = |digits: &[u16], weight: i16, scale: u16| {
            let mut raw = (digits.len() as u16).to_be_bytes().to_vec();
            raw.extend_from_slice(&weight.to_be_bytes());
            raw.extend_from_slice(&0u16.to_be_bytes());
            raw.extend_from_slice(&scale.to_be_bytes());
            for d in digits {
                raw.extend_from_slice(&d.to_be_bytes());
            }
            bound(&raw)
        };
        let mut raw = vec![LOWER_INCLUSIVE];
        raw.extend(num(&[1, 5000], 0, 1));
        raw.extend(num(&[2, 2500], 0, 2));
        assert_eq!(json(&Type::NUM_RANGE, &raw), r#"{"Lower":1.5,"Upper":2.25,"LowerType":105,"UpperType":101,"Valid":true}"#);
    }

    #[test]
    fn truncated_ranges_are_errors() {
        assert!(decode(&Type::INT4_RANGE, &[]).is_err());
        assert!(decode(&Type::INT4_RANGE, &[LOWER_INCLUSIVE, 0, 0, 0, 4, 0]).is_err());
    }
}
