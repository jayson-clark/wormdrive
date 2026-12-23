//! Messages that end up in a log.

use std::io::Write;

/// Print a message to stderr. If that's not possible (the disk with the log is full), it's
/// lost: `eprintln!` would panic, and that ends the daemon.
pub fn report(message: &str) {
    let _ = writeln!(std::io::stderr(), "{}", printable(message));
}

/// `s` on one line, and without anything a terminal would act on. File names, and what peers
/// send, can have any characters.
pub fn printable(s: &str) -> String {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    s.chars().map(|c| if hidden(c) { c.escape_default().to_string() } else { c.to_string() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_hidden_in_a_log_line() {
        assert_eq!(printable("ünï/é 日本 .txt"), "ünï/é 日本 .txt");
        assert_eq!(printable("a\n[1.0s] b\x1b[2J\u{202e}"), "a\\n[1.0s] b\\u{1b}[2J\\u{202e}");
    }
}
