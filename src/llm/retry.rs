use super::*;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn number(s: &str, len: usize) -> Option<u64> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn year_start(year: u64) -> u64 {
    let y = year - 1;
    365 * y + y / 4 - y / 100 + y / 400
}

// IMF-fixdate and the two obsolete HTTP-date forms. No local timezone.
fn http_date(s: &str, now: u64) -> Option<u64> {
    let mut fields = s.split_ascii_whitespace();
    let weekday = fields.next()?;
    let short = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let full = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    let (day, month, year, clock) = if let Some(day_name) = weekday.strip_suffix(',') {
        let date = fields.next()?;
        let ymd = if short.contains(&day_name) {
            (number(date, 2)?, fields.next()?, number(fields.next()?, 4)?)
        } else if full.contains(&day_name) {
            let mut parts = date.split('-');
            let d = number(parts.next()?, 2)?;
            let m = parts.next()?;
            let mut y = number(parts.next()?, 2)? + 2000;
            if parts.next().is_some() {
                return None;
            }
            if year_start(y) > year_start(1970) + now / 86400 + 18262 {
                y -= 100;
            }
            (d, m, y)
        } else {
            return None;
        };
        let clock = fields.next()?;
        if fields.next()? != "GMT" {
            return None;
        }
        (ymd.0, ymd.1, ymd.2, clock)
    } else {
        if !short.contains(&weekday) {
            return None;
        }
        let m = fields.next()?;
        let d = fields.next()?;
        let t = fields.next()?;
        if d.len() > 2 {
            return None;
        }
        (number(d, d.len())?, m, number(fields.next()?, 4)?, t)
    };
    if fields.next().is_some() || year < 1601 {
        return None;
    }
    let index = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|&m| m == month)?;
    let leap = year_start(year + 1) - year_start(year) == 366;
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut t = clock.split(':');
    let (h, m, s) = (
        number(t.next()?, 2)?,
        number(t.next()?, 2)?,
        number(t.next()?, 2)?,
    );
    if t.next().is_some() || h >= 24 || m >= 60 || s > 60 || day == 0 || day > lengths[index] {
        return None;
    }
    let days = year_start(year) + lengths[..index].iter().sum::<u64>() + day - 1;
    Some((days * 86400 + h * 3600 + m * 60 + s).saturating_sub(year_start(1970) * 86400))
}

fn hint(value: &str, now: u64) -> Result<Duration> {
    let seconds = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        value
            .parse::<u64>()
            .map_err(|_| PocketError::Limit("Retry-After overflow"))?
    } else {
        http_date(value, now)
            .unwrap_or_default()
            .saturating_sub(now)
    };
    Ok(Duration::from_secs(seconds))
}

fn delay(attempt: u32, sample: u32, server: Duration, remaining: Duration) -> Option<Duration> {
    if !(1..=3).contains(&attempt) {
        return None;
    }
    let ceiling = (500u64 << (attempt - 1)).min(8000);
    let jitter = (u64::from(sample) * (ceiling + 1)) >> 32;
    let wait = server.max(Duration::from_millis(jitter));
    (wait <= Duration::from_secs(60) && wait < remaining).then_some(wait)
}

pub(super) fn wait(
    attempt: u32,
    status: u16,
    header: Option<&str>,
    control: RunControl<'_>,
    emit: &mut Emit<'_>,
) -> Result<bool> {
    if attempt >= 4 || !(matches!(status, 429 | 500..=599)) {
        return Ok(false);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?;
    let server = hint(header.unwrap_or_default(), now.as_secs())?;
    let mut bytes = [0; 4];
    getrandom::fill(&mut bytes)
        .map_err(|_| PocketError::Protocol("retry randomness unavailable"))?;
    let Some(delay) = delay(
        attempt,
        u32::from_ne_bytes(bytes),
        server,
        control.remaining()?,
    ) else {
        return Ok(false);
    };
    emit(StreamEvent::Retry {
        attempt: attempt + 1,
        delay,
        status,
    })?;
    let target = Instant::now() + delay;
    loop {
        let budget = control.remaining()?;
        let left = target.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(true);
        }
        std::thread::sleep(left.min(budget).min(Duration::from_millis(50)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_seconds_malformed_and_overflow() {
        for s in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(hint(s, 784111770).unwrap().as_secs(), 7);
        }
        assert_eq!(hint("0001", 1).unwrap().as_secs(), 1);
        for s in [
            "+3",
            "Sun, 31 Feb 2099 00:00:00 GMT",
            "bad",
            "Thu, 01 Jan 1970 00:00:00 GMT",
        ] {
            assert_eq!(hint(s, 1).unwrap(), Duration::ZERO);
        }
        assert!(hint("18446744073709551616", 0).is_err());
    }

    #[test]
    fn jitter_deadline_server_floor_and_retry_limit() {
        assert!(
            !wait(1, 0, None, crate::llm::tests::control(), &mut |_| panic!(
                "synthetic retry"
            ))
            .unwrap()
        );
        let budget = Duration::from_secs(90);
        for (k, ms) in [(1, 500), (2, 1000), (3, 2000)] {
            assert_eq!(
                delay(k, u32::MAX, Duration::ZERO, budget)
                    .unwrap()
                    .as_millis(),
                ms
            );
        }
        assert_eq!(
            delay(2, 0, Duration::from_secs(7), budget)
                .unwrap()
                .as_secs(),
            7
        );
        assert!(delay(4, 0, Duration::ZERO, budget).is_none());
        assert!(delay(1, 0, Duration::from_secs(61), budget).is_none());
        assert!(delay(1, 0, Duration::from_secs(5), Duration::from_secs(4)).is_none());
    }
}
