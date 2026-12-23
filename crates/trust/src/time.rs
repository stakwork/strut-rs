//! RFC 3339 in UTC, and nothing looser: `2026-01-31T09:30:00Z`, with an
//! optional fraction as JavaScript writes it.

use time::format_description::well_known::Rfc3339;

pub type Time = time::OffsetDateTime;

pub fn now() -> Time {
    Time::now_utc()
}

/// Seconds since 1970, as Baklava counts. A clock set before that gives 0.
pub fn unix() -> u64 {
    u64::try_from(now().unix_timestamp()).unwrap_or(0)
}

/// The moment so many seconds after 1970.
pub fn from_unix(seconds: u64) -> Option<Time> {
    Time::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()
}

pub fn parse(s: &str) -> Option<Time> {
    let b = s.as_bytes();
    let rest = b.get(19..)?.strip_suffix(b"Z")?;
    let fraction = match rest {
        [] => true,
        [b'.', digits @ ..] => {
            (1..=9).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    };
    // Leap seconds are refused: the parser would quietly move them.
    if !fraction || b[10] != b'T' || &b[17..19] == b"60" {
        return None;
    }
    Time::parse(s, &Rfc3339).ok()
}

/// Whole seconds, e.g. `2026-01-31T09:30:00Z`.
pub fn format(t: Time) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    let (date, clock) = (t.date(), t.time());
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        date.year(),
        u8::from(date.month()),
        date.day(),
        clock.hour(),
        clock.minute(),
        clock.second(),
    )
}
