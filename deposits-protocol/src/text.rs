//! Text a stranger wrote, cut for a log line or a tag: the one place that slices a string.
#![allow(clippy::string_slice)]

/// The first `n` bytes of `s`, or what there is of it, cut where a character ends. `&s[..n]` panics
/// on a shorter string and inside a character, and nearly everything we shorten (ids, keys, names)
/// came in somebody's event.
pub fn head(s: &str, n: usize) -> &str {
    let mut end = n.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The last `n` bytes of `s`, or what there is of it, cut where a character starts.
pub fn tail(s: &str, n: usize) -> &str {
    let mut start = s.len().saturating_sub(n);
    while !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// A compressed key's x-only half, in hex; anything else as it is.
pub fn x_only(key: &str) -> &str {
    if key.len() == 66 {
        key.get(2..).unwrap_or(key)
    } else {
        key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_where_a_character_ends() {
        let euros = "€".repeat(22);
        for n in 0..70 {
            assert!(euros.starts_with(head(&euros, n)) && head(&euros, n).len() <= n);
            assert!(euros.ends_with(tail(&euros, n)) && tail(&euros, n).len() <= n);
        }
        assert_eq!((head("abcdef", 4), head("ab", 4), head("", 4)), ("abcd", "ab", ""));
        assert_eq!((tail("abcdef", 4), tail("ab", 4), tail("", 4)), ("cdef", "ab", ""));
        assert_eq!(x_only(&euros), euros);
        assert_eq!(x_only(&"02".repeat(33)), "02".repeat(32));
    }
}
