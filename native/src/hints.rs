//! Approximate locations are for diagnostics only. They never authorize an edit.

/// Keep Python character indices alongside the normalized characters. Spacing
/// and typography are separate passes, so a hint never assumes both changes.
fn normalized(text: &str, spacing: bool) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut blank = false;
    text.chars().enumerate().filter_map(move |(i, ch)| {
        let value = if spacing {
            let was_blank = blank;
            blank = matches!(ch, ' ' | '\t');
            if blank && was_blank {
                return None;
            }
            if blank { ' ' } else { ch }
        } else {
            match ch {
                '‘' | '’' => '\'',
                '“' | '”' => '"',
                '\u{a0}' | '\u{202f}' | '\u{2009}' => ' ',
                _ => ch,
            }
        };
        Some((i, value))
    })
}

pub fn normalized_start(text: &str, fragment: &str, spacing: bool) -> Option<usize> {
    let flatten = |s: &str| normalized(s, spacing).map(|(_, ch)| ch).collect::<String>();
    let needle = flatten(fragment);
    if needle.is_empty() {
        return None;
    }
    let haystack = flatten(text);
    let start = haystack.find(&needle)?;
    // Skip only one character so overlapping occurrences count as ambiguous.
    let next = start + needle.chars().next()?.len_utf8();
    if haystack[next..].contains(&needle) {
        return None;
    }
    let column = haystack[..start].chars().count();
    if spacing {
        normalized(text, true).nth(column).map(|(i, _)| i)
    } else {
        Some(column)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_count_original_characters() {
        let text = "🍎\t  é\nl’eau\u{202f}:\t  2";
        assert_eq!(normalized_start(text, "l'eau :", false), Some(6));
        assert_eq!(normalized_start(text, ": 2", true), Some(12));
        assert_eq!(normalized_start(text, "l'eau : 2", true), None);
    }

    #[test]
    fn ambiguous_and_empty_matches_have_no_location() {
        assert_eq!(normalized_start("ààà", "àà", false), None);
        assert_eq!(normalized_start("a   a\ta", "a a", true), None);
        assert_eq!(normalized_start("", "", true), None);
    }
}
