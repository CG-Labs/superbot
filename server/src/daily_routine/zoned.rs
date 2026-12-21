//! A local wall-clock time on a local date in an IANA time zone, as an instant (ADR 0384).
//! Daylight saving makes some local times happen twice and others never; each local date
//! still gets exactly one instant.

use chrono::{DateTime, Duration, LocalResult, NaiveDate, NaiveTime, Offset, TimeZone, Utc};
use chrono_tz::Tz;

/// An IANA zone by its exact name, such as `Europe/Zurich`.
pub fn zone(name: &str) -> Option<Tz> {
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    name.parse::<Tz>().ok()
}

/// A time of day written `HH:MM`, 24-hour.
pub fn time(s: &str) -> Option<NaiveTime> {
    let b = s.as_bytes();
    if b.len() != 5 || b[2] != b':' || !b.iter().enumerate().all(|(i, c)| i == 2 || c.is_ascii_digit()) {
        return None;
    }
    NaiveTime::parse_from_str(s, "%H:%M").ok()
}

/// When `time` happens on `date` in `tz`, in unix milliseconds. A time that happens twice
/// (clocks going back) is the first; one that never happens (clocks going forward) is read
/// with the offset from before the change, as RFC 5545 does, so `02:30` on Zurich's spring
/// change is `03:30` summer time.
pub fn instant(tz: Tz, date: NaiveDate, time: NaiveTime) -> i64 {
    let local = date.and_time(time);
    match tz.from_local_datetime(&local) {
        LocalResult::Single(t) | LocalResult::Ambiguous(t, _) => t.timestamp_millis(),
        LocalResult::None => {
            let mut back = local;
            for _ in 0..48 {
                back -= Duration::hours(1);
                if let Some(t) = tz.from_local_datetime(&back).earliest() {
                    let offset = i64::from(t.offset().fix().local_minus_utc());
                    return (local - Duration::seconds(offset)).and_utc().timestamp_millis();
                }
            }
            local.and_utc().timestamp_millis()
        }
    }
}

/// The local date in `tz` at `at` (unix milliseconds).
pub fn local_date(tz: Tz, at: i64) -> NaiveDate {
    DateTime::<Utc>::from_timestamp_millis(at).unwrap_or_default().with_timezone(&tz).date_naive()
}

/// The span a date's occurrence covers: from the previous date's scheduled instant up to its
/// own, so consecutive dates meet exactly, 23 or 25 hours long across a clock change.
pub fn window(tz: Tz, date: NaiveDate, time: NaiveTime) -> (i64, i64) {
    let before = date.pred_opt().unwrap_or(date);
    (instant(tz, before, time), instant(tz, date, time))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn utc(s: &str) -> i64 {
        DateTime::parse_from_rfc3339(s).unwrap().timestamp_millis()
    }

    fn at(z: &str, d: &str, t: &str) -> i64 {
        instant(zone(z).unwrap(), day(d), time(t).unwrap())
    }

    #[test]
    fn times_and_zones_are_exact() {
        assert!(time("07:30").is_some());
        assert!(time("00:00").is_some() && time("23:59").is_some());
        for bad in ["7:30", "24:00", "07:60", "07:30:00", "0730", "07-30", "+7:30", " 7:30", ""] {
            assert!(time(bad).is_none(), "{bad}");
        }
        assert!(zone("Europe/Zurich").is_some() && zone("America/New_York").is_some());
        for bad in ["", "Mars/Olympus", "europe/zurich ", "../etc/passwd", "+01:00"] {
            assert!(zone(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn ordinary_days_are_the_local_time() {
        assert_eq!(at("Europe/Zurich", "2027-01-15", "07:30"), utc("2027-01-15T06:30:00Z"));
        assert_eq!(at("Europe/Zurich", "2027-07-15", "07:30"), utc("2027-07-15T05:30:00Z"));
        assert_eq!(at("Europe/London", "2027-07-15", "07:30"), utc("2027-07-15T06:30:00Z"));
        assert_eq!(at("America/New_York", "2027-01-15", "07:30"), utc("2027-01-15T12:30:00Z"));
    }

    #[test]
    fn a_missing_local_time_moves_forward_by_the_gap() {
        // Zurich: 02:00 CET becomes 03:00 CEST on 28 March 2027.
        assert_eq!(at("Europe/Zurich", "2027-03-28", "02:30"), utc("2027-03-28T01:30:00Z"));
        assert_eq!(at("Europe/Zurich", "2027-03-28", "02:00"), utc("2027-03-28T01:00:00Z"));
        assert_eq!(at("Europe/Zurich", "2027-03-28", "03:00"), utc("2027-03-28T01:00:00Z"), "the first real minute after the gap");
        // London: 01:00 GMT becomes 02:00 BST.
        assert_eq!(at("Europe/London", "2027-03-28", "01:30"), utc("2027-03-28T01:30:00Z"));
        // New York: 02:00 EST becomes 03:00 EDT on 14 March 2027.
        assert_eq!(at("America/New_York", "2027-03-14", "02:30"), utc("2027-03-14T07:30:00Z"));
    }

    #[test]
    fn a_repeated_local_time_is_its_first() {
        // Zurich: 03:00 CEST goes back to 02:00 CET on 31 October 2027.
        assert_eq!(at("Europe/Zurich", "2027-10-31", "02:30"), utc("2027-10-31T00:30:00Z"));
        // London: 02:00 BST goes back to 01:00 GMT.
        assert_eq!(at("Europe/London", "2027-10-31", "01:30"), utc("2027-10-31T00:30:00Z"));
        // New York: 02:00 EDT goes back to 01:00 EST on 7 November 2027.
        assert_eq!(at("America/New_York", "2027-11-07", "01:30"), utc("2027-11-07T05:30:00Z"));
    }

    #[test]
    fn windows_meet_and_stretch_across_clock_changes() {
        let (z, t) = (zone("Europe/Zurich").unwrap(), time("07:30").unwrap());
        let (a_from, a_to) = window(z, day("2027-03-28"), t);
        let (b_from, _) = window(z, day("2027-03-29"), t);
        assert_eq!(a_to, b_from, "no gap or overlap between days");
        assert_eq!(a_to - a_from, 23 * 3_600_000, "spring forward: 23 hours");
        let (from, to) = window(z, day("2027-10-31"), t);
        assert_eq!(to - from, 25 * 3_600_000, "fall back: 25 hours");
        // A repeated time is its first, so the change day itself is still 24 hours; the day
        // after takes the extra hour.
        let (ny, t) = (zone("America/New_York").unwrap(), time("01:30").unwrap());
        let (from, to) = window(ny, day("2027-11-07"), t);
        assert_eq!(to - from, 24 * 3_600_000);
        let (from, to) = window(ny, day("2027-11-08"), t);
        assert_eq!(to - from, 25 * 3_600_000);
    }

    #[test]
    fn local_dates_follow_the_zone() {
        let z = zone("America/New_York").unwrap();
        assert_eq!(local_date(z, utc("2027-01-16T03:00:00Z")), day("2027-01-15"));
        assert_eq!(local_date(zone("Europe/Zurich").unwrap(), utc("2027-01-15T23:30:00Z")), day("2027-01-16"));
    }
}
