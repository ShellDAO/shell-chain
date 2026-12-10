use time::{macros::format_description, OffsetDateTime, UtcOffset};

pub fn now_compact() -> Result<String, time::error::Format> {
    compact_utc(OffsetDateTime::now_utc())
}

fn compact_utc(timestamp: OffsetDateTime) -> Result<String, time::error::Format> {
    timestamp
        .to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[year][month][day]T[hour][minute][second]"
        ))
}

pub fn now_rfc3339() -> Result<String, time::error::Format> {
    rfc3339_utc(OffsetDateTime::now_utc())
}

fn rfc3339_utc(timestamp: OffsetDateTime) -> Result<String, time::error::Format> {
    let timestamp = timestamp.to_offset(UtcOffset::UTC);
    let mut text = timestamp.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second]"
    ))?;
    let nanos = timestamp.nanosecond();
    // Preserve the existing CSV representation: no fraction, or 3/6/9 digits.
    match nanos {
        0 => {}
        n if n.is_multiple_of(1_000_000) => text.push_str(&format!(".{:03}", n / 1_000_000)),
        n if n.is_multiple_of(1_000) => text.push_str(&format!(".{:06}", n / 1_000)),
        n => text.push_str(&format!(".{n:09}")),
    }
    text.push_str("+00:00");
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::{compact_utc, rfc3339_utc};
    use time::macros::datetime;

    #[test]
    fn preserves_compact_utc_filename() {
        assert_eq!(
            compact_utc(datetime!(2024-02-29 01:01:02 +01:00)).unwrap(),
            "20240229T000102"
        );
    }

    #[test]
    fn preserves_utc_offset_and_fraction_precision() {
        let base = datetime!(2024-02-29 00:01:02 UTC);
        for (nanos, suffix) in [
            (0, ""),
            (1_000_000, ".001"),
            (1_010_000, ".001010"),
            (1_010_001, ".001010001"),
        ] {
            let timestamp = base.replace_nanosecond(nanos).unwrap();
            assert_eq!(
                rfc3339_utc(timestamp).unwrap(),
                format!("2024-02-29T00:01:02{suffix}+00:00")
            );
        }
    }
}
