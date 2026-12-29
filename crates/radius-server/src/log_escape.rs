//! Escaping of untrusted text placed in log fields (CWE-117).
//!
//! Peer-supplied strings (User-Name, NAS-Identifier, EAP identity, realm,
//! certificate CN, error text that embeds them) go through [`LogEscaped`] at
//! every `tracing` call site, so a crafted value cannot split or forge a log
//! line, inject terminal escapes, or hide text behind bidi controls.
//!
//! The escaped output of one value is bounded to [`LOG_FIELD_MAX_BYTES`]
//! bytes, marker included. Escaping is per char with `char::escape_debug`:
//! control characters, line breaks (LF, CR, U+0085, U+2028, U+2029), ESC,
//! NUL, DEL, format and bidi characters (U+200B, U+202E, ...),
//! Grapheme_Extend (combining) characters, `\`, `"` and `'` are written as
//! escape sequences; everything else is written as is.
//!
//! Two forms:
//!
//! - `Debug` (`field = ?LogEscaped(..)`) wraps the escaped text in `"`, so a
//!   value containing a space or `=` (`alice client=forged`) stays one quoted
//!   value and cannot forge a `key=value` field. Use it for every structured
//!   tracing field.
//! - `Display` (`%LogEscaped(..)` or `{}`) writes the escaped text unquoted,
//!   for prose: inside a message, after a `: ` or between the message's own
//!   quotes.

use std::fmt::{self, Write as _};

/// Upper bound, in bytes, on the text one [`LogEscaped`] or
/// [`LogEscapedBytes`] value writes, quotes (`Debug`) and truncation marker
/// included. Any 253-octet printable ASCII string fits (506 bytes when every
/// char is `\`, `"` or `'`); values with many control, format or combining
/// characters, and long error texts, can be cut.
pub const LOG_FIELD_MAX_BYTES: usize = 512;

/// Appended when the escaped text was cut to fit [`LOG_FIELD_MAX_BYTES`]
/// (after the closing quote in the `Debug` form). The marker is a hint for
/// the reader and is not authenticated: in the `Display` form a value that
/// itself ends in this text looks the same as a cut one.
pub const TRUNCATION_MARKER: &str = "...[truncated]";

/// Display and Debug adapter for untrusted text in log fields.
///
/// Each char is escaped with `char::escape_debug`. This matches
/// `str::escape_debug` except that a Grapheme_Extend (combining) char is
/// escaped everywhere, not only at the start of the string: stricter, and
/// it keeps the output injective piece by piece so truncation never splits an
/// escape sequence or a UTF-8 char. Output is bounded to
/// [`LOG_FIELD_MAX_BYTES`] bytes; a longer escape is cut at a piece boundary
/// and ends with [`TRUNCATION_MARKER`].
///
/// `Debug` writes the same escaped text between `"` (see the module docs:
/// `?` for `key = value` fields, `%` for prose). Neither form ever writes the
/// input unescaped, so a username is safe in both.
pub struct LogEscaped<'a>(pub &'a str);

impl<'a> LogEscaped<'a> {
    /// Escape arbitrary peer bytes: valid UTF-8 runs as for `&str`, each
    /// invalid byte as `\xNN` (lowercase hex). Lossless: `\` is itself
    /// escaped, so a literal `\xff` in valid text logs as `\\xff` and never
    /// collides with a real invalid byte. Same bound and marker.
    pub fn lossy(bytes: &'a [u8]) -> LogEscapedBytes<'a> {
        LogEscapedBytes(bytes)
    }

    /// An optional value for a structured tracing field, in the quoted form.
    /// `None` writes no field at all.
    #[must_use]
    pub fn optional(value: Option<&'a str>) -> Option<tracing::field::DebugValue<Self>> {
        value.map(|v| tracing::field::debug(LogEscaped(v)))
    }
}

/// Display and Debug adapter returned by [`LogEscaped::lossy`]; the forms
/// are as for [`LogEscaped`].
pub struct LogEscapedBytes<'a>(pub &'a [u8]);

impl LogEscaped<'_> {
    fn pieces(&self) -> impl Iterator<Item = Piece> + Clone + '_ {
        self.0.chars().map(Piece::Char)
    }
}

impl LogEscapedBytes<'_> {
    fn pieces(&self) -> impl Iterator<Item = Piece> + Clone + '_ {
        self.0.utf8_chunks().flat_map(|chunk| {
            let valid = chunk.valid().chars().map(Piece::Char);
            let invalid = chunk.invalid().iter().map(|&b| Piece::Byte(b));
            valid.chain(invalid)
        })
    }
}

impl fmt::Display for LogEscaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bounded(f, self.pieces(), Quote::None)
    }
}

impl fmt::Debug for LogEscaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bounded(f, self.pieces(), Quote::Double)
    }
}

impl fmt::Display for LogEscapedBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bounded(f, self.pieces(), Quote::None)
    }
}

impl fmt::Debug for LogEscapedBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bounded(f, self.pieces(), Quote::Double)
    }
}

/// Whether the escaped text is written between `"` (`Debug`) or bare.
#[derive(Clone, Copy)]
enum Quote {
    None,
    Double,
}

impl Quote {
    /// The quote written at each end, empty for [`Quote::None`].
    fn mark(self) -> &'static str {
        match self {
            Quote::None => "",
            Quote::Double => "\"",
        }
    }
}

/// One unit of output, written whole or not at all.
#[derive(Clone, Copy)]
enum Piece {
    /// A char, written through `char::escape_debug`.
    Char(char),
    /// An invalid UTF-8 byte, written as `\xNN`.
    Byte(u8),
}

impl Piece {
    /// Length in bytes of the escaped form.
    fn len(self) -> usize {
        match self {
            Piece::Char(c) => {
                let escaped = c.escape_debug().len();
                // An escape sequence is ASCII, so its char count is its byte
                // count; an unescaped char is written as its UTF-8 encoding.
                if escaped > 1 { escaped } else { c.len_utf8() }
            }
            Piece::Byte(_) => 4,
        }
    }

    fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Piece::Char(c) => c.escape_debug().try_for_each(|e| f.write_char(e)),
            Piece::Byte(b) => write!(f, "\\x{b:02x}"),
        }
    }
}

/// Write `pieces` escaped between `quote`s, cut to [`LOG_FIELD_MAX_BYTES`]
/// (quotes included) with the marker after the closing quote when the whole
/// text would not fit. The closing quote is always written. Two passes over a
/// borrowed input; no allocation.
fn write_bounded(
    f: &mut fmt::Formatter<'_>,
    pieces: impl Iterator<Item = Piece> + Clone,
    quote: Quote,
) -> fmt::Result {
    let quotes = 2 * quote.mark().len();
    let room = LOG_FIELD_MAX_BYTES - quotes;
    let cut = !fits(pieces.clone(), room);
    let budget = if cut {
        room - TRUNCATION_MARKER.len()
    } else {
        room
    };
    f.write_str(quote.mark())?;
    write_within(f, pieces, budget)?;
    f.write_str(quote.mark())?;
    if cut {
        f.write_str(TRUNCATION_MARKER)?;
    }
    Ok(())
}

/// Write whole pieces while their escaped total stays within `budget`.
fn write_within(
    f: &mut fmt::Formatter<'_>,
    pieces: impl Iterator<Item = Piece>,
    budget: usize,
) -> fmt::Result {
    let mut used = 0;
    for piece in pieces {
        used += piece.len();
        if used > budget {
            break;
        }
        piece.write(f)?;
    }
    Ok(())
}

/// Whether the escaped total stays within `room` bytes; stops at the first
/// piece past it.
fn fits(pieces: impl Iterator<Item = Piece>, room: usize) -> bool {
    let mut total = 0;
    for piece in pieces {
        total += piece.len();
        if total > room {
            return false;
        }
    }
    true
}

/// Log capture for call-site tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogSink {
        fn text(&self) -> String {
            let bytes = self.0.lock().unwrap_or_else(|p| p.into_inner());
            String::from_utf8_lossy(&bytes).into_owned()
        }

        fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
            let writer = self.clone();
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish()
        }
    }

    /// tracing-core caches per-callsite interest. With exactly one registered
    /// `Dispatch` it computes that interest from whichever dispatcher is
    /// current on the thread that first hits the callsite, so a sibling test
    /// thread with no subscriber can cache `never`. A second live `Dispatch`
    /// makes the registry consult every registered dispatcher; the caller
    /// then rebuilds the cache.
    fn second_dispatch() -> tracing::Dispatch {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        )
    }

    /// Capture every tracing event (TRACE and up) emitted while `f` runs.
    pub(crate) fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
        let sink = LogSink::default();
        let _second = second_dispatch();
        let value = tracing::subscriber::with_default(sink.subscriber(), || {
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        (value, sink.text())
    }

    /// RAII capture for current-thread `#[tokio::test]`s: installs a default
    /// subscriber until dropped; [`LogCapture::text`] returns what was
    /// captured so far.
    pub(crate) struct LogCapture {
        sink: LogSink,
        _guard: tracing::subscriber::DefaultGuard,
        _second: tracing::Dispatch,
    }

    impl LogCapture {
        pub(crate) fn start() -> Self {
            let sink = LogSink::default();
            let guard = tracing::subscriber::set_default(sink.subscriber());
            let second = second_dispatch();
            tracing::callsite::rebuild_interest_cache();
            LogCapture {
                sink,
                _guard: guard,
                _second: second,
            }
        }

        pub(crate) fn text(&self) -> String {
            self.sink.text()
        }
    }

    /// The lines of `log` that contain `needle`.
    pub(crate) fn lines_with<'a>(log: &'a str, needle: &str) -> Vec<&'a str> {
        log.lines().filter(|l| l.contains(needle)).collect()
    }

    /// The line a forged peer value would start, were its line break written
    /// raw.
    pub(crate) const FORGED: &str = r#"{"event":"forged"}"#;
    /// The forged tail as `LogEscaped` writes it, after the escaped break.
    pub(crate) const ESCAPED_FORGED: &str = r#"\n{\"event\":\"forged\"}"#;

    /// `prefix`, a line break and the forged line.
    pub(crate) fn forged_value(prefix: &str) -> String {
        format!("{prefix}\n{FORGED}")
    }

    /// The log has no forged line, and every line carrying the static text
    /// `message` (at least one) holds the escaped forged tail.
    pub(crate) fn assert_escaped_on(log: &str, message: &str) {
        assert!(!has_forged_line(log, FORGED), "forged log line: {message}");
        let lines = lines_with(log, message);
        assert!(!lines.is_empty(), "expected log line missing: {message}");
        assert!(
            lines.iter().all(|l| l.contains(ESCAPED_FORGED)),
            "peer value not escaped on its log line: {message}"
        );
    }

    /// As [`assert_escaped_on`], for a structured `field = value`: every line
    /// carrying `message` also writes `field="..."`, the quoted `Debug` form
    /// of `?LogEscaped`, so a space or `=` in the value cannot forge another
    /// field. Fails if the field goes back to `%LogEscaped` (written bare).
    pub(crate) fn assert_field_escaped_on(log: &str, message: &str, field: &str) {
        assert_escaped_on(log, message);
        let quoted = format!("{field}=\"");
        assert!(
            lines_with(log, message).iter().all(|l| l.contains(&quoted)),
            "peer field not quoted on its log line: {message}"
        );
    }

    /// Text that would pass for a `key=value` field, were it written bare.
    pub(crate) const FORGED_FIELD: &str = "client=forged";

    /// `prefix`, a forged field, a quote that tries to close the value, and
    /// a forged line.
    pub(crate) fn hostile_value(prefix: &str) -> String {
        forged_value(&format!("{prefix} {FORGED_FIELD}\" {FORGED_FIELD}"))
    }

    /// `line` without its quoted values (`\` escapes the next char inside).
    fn outside_quotes(line: &str) -> String {
        let mut outside = String::new();
        let mut quoted = false;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => quoted = !quoted,
                '\\' if quoted => {
                    chars.next();
                }
                _ if !quoted => outside.push(c),
                _ => {}
            }
        }
        outside
    }

    /// Every line carrying `message` (at least one) writes `field="..."`, and
    /// a [`hostile_value`] in it stays on that line and inside the quotes. It
    /// also holds for error text that is escaped twice (by its own `Display`
    /// and at the call site).
    pub(crate) fn assert_hostile_field_contained(log: &str, message: &str, field: &str) {
        assert!(!has_forged_line(log, FORGED), "forged log line: {message}");
        let lines = lines_with(log, message);
        assert!(!lines.is_empty(), "expected log line missing: {message}");
        for line in lines {
            let (_, value) = line
                .split_once(&format!("{field}=\""))
                .unwrap_or_else(|| panic!("{field} not quoted: {message}"));
            assert!(value.contains(FORGED_FIELD), "{field} not hostile");
            assert!(
                !outside_quotes(line).contains(FORGED_FIELD),
                "{field} forges a field: {message}"
            );
        }
    }

    /// Whether some line of `log` starts with `forged`, i.e. a peer value
    /// split the record and forged a line of its own.
    pub(crate) fn has_forged_line(log: &str, forged: &str) -> bool {
        log.lines().any(|l| l.starts_with(forged))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESC_SEQ: &str = "\\u{1b}";

    fn esc(s: &str) -> String {
        LogEscaped(s).to_string()
    }

    fn esc_bytes(b: &[u8]) -> String {
        LogEscaped::lossy(b).to_string()
    }

    #[test]
    fn crlf_escaped() {
        assert_eq!(esc("a\r\nb"), r"a\r\nb");
    }

    #[test]
    fn esc_and_ansi_escaped() {
        assert_eq!(esc("\x1b[31mX"), r"\u{1b}[31mX");
    }

    #[test]
    fn nul_and_del_escaped() {
        assert_eq!(esc("a\0b\x7f"), r"a\0b\u{7f}");
    }

    #[test]
    fn bidi_and_line_separators_escaped() {
        assert_eq!(esc("\u{202e}"), r"\u{202e}");
        assert_eq!(esc("\u{2028}"), r"\u{2028}");
        assert_eq!(esc("\u{2029}"), r"\u{2029}");
        assert_eq!(esc("\u{85}"), r"\u{85}");
        assert_eq!(esc("\u{200b}"), r"\u{200b}");
    }

    #[test]
    fn backslash_and_quotes_escaped() {
        assert_eq!(esc("\\\"'"), r#"\\\"\'"#);
    }

    #[test]
    fn escaping_is_injective() {
        assert_ne!(esc("\\n"), esc("\n"));
        assert_eq!(esc("\\n"), r"\\n");
    }

    #[test]
    fn printable_unicode_unchanged() {
        let input = "\u{e9}lan \u{7528}\u{6237}";
        assert_eq!(esc(input), input);
    }

    #[test]
    fn combining_mark_escaped_everywhere() {
        assert_eq!(esc("e\u{301}"), r"e\u{301}");
    }

    #[test]
    fn short_input_matches_previous_behaviour() {
        let input = "user\r\n\x1b[0m\0\u{202e}\\\"x'";
        assert_eq!(esc(input), input.escape_debug().to_string());
    }

    #[test]
    fn long_input_is_bounded() {
        let out = esc(&"a".repeat(10_000));
        assert!(out.len() <= LOG_FIELD_MAX_BYTES);
        let prefix = out.strip_suffix(TRUNCATION_MARKER).expect("marker");
        assert!(prefix.bytes().all(|b| b == b'a'));
        assert_eq!(prefix.len(), LOG_FIELD_MAX_BYTES - TRUNCATION_MARKER.len());
    }

    #[test]
    fn exactly_at_bound_not_truncated() {
        let at = "a".repeat(LOG_FIELD_MAX_BYTES);
        assert_eq!(esc(&at), at);
        let over = esc(&"a".repeat(LOG_FIELD_MAX_BYTES + 1));
        assert!(over.ends_with(TRUNCATION_MARKER));
        assert!(over.len() <= LOG_FIELD_MAX_BYTES);
    }

    #[test]
    fn escape_never_split_at_bound() {
        let out = esc(&"\x1b".repeat(200));
        assert!(out.len() <= LOG_FIELD_MAX_BYTES);
        let prefix = out.strip_suffix(TRUNCATION_MARKER).expect("marker");
        assert!(!prefix.is_empty());
        assert_eq!(prefix.len() % ESC_SEQ.len(), 0);
        assert_eq!(prefix.replace(ESC_SEQ, ""), "");
    }

    #[test]
    fn multibyte_never_split_at_bound() {
        let ch = '\u{7528}';
        let out = esc(&ch.to_string().repeat(300));
        assert!(out.len() <= LOG_FIELD_MAX_BYTES);
        let prefix = out.strip_suffix(TRUNCATION_MARKER).expect("marker");
        assert!(prefix.chars().all(|c| c == ch));
        assert_eq!(prefix.len() % ch.len_utf8(), 0);
    }

    #[test]
    fn lossy_invalid_bytes_as_hex() {
        assert_eq!(esc_bytes(b"a\nb\xff\xfe"), r"a\nb\xff\xfe");
    }

    #[test]
    fn lossy_valid_utf8_equals_str_path() {
        let input = "x\r\n\u{1b}\u{202e}\u{7528}";
        assert_eq!(esc_bytes(input.as_bytes()), esc(input));
    }

    #[test]
    fn lossy_literal_backslash_x_distinct() {
        let literal = esc_bytes(b"\\xff");
        let invalid = esc_bytes(b"\xff");
        assert_eq!(literal, r"\\xff");
        assert_eq!(invalid, r"\xff");
        assert_ne!(literal, invalid);
    }

    #[test]
    fn lossy_is_bounded() {
        let out = esc_bytes(&[0xff; 2_000]);
        assert!(out.len() <= LOG_FIELD_MAX_BYTES);
        let prefix = out.strip_suffix(TRUNCATION_MARKER).expect("marker");
        assert_eq!(prefix.replace(r"\xff", ""), "");
    }

    fn dbg(s: &str) -> String {
        format!("{:?}", LogEscaped(s))
    }

    #[test]
    fn debug_always_quoted() {
        assert_eq!(dbg("alice"), r#""alice""#);
        assert_eq!(dbg(""), r#""""#);
        assert_eq!(dbg("a\r\nb"), r#""a\r\nb""#);
    }

    #[test]
    fn debug_quote_space_and_equals_stay_inside() {
        assert_eq!(
            dbg(r#"alice" client="forged"#),
            r#""alice\" client=\"forged""#
        );
        assert_eq!(dbg("alice client=forged"), r#""alice client=forged""#);
    }

    #[test]
    fn debug_bound_counts_quotes() {
        let fits = "a".repeat(LOG_FIELD_MAX_BYTES - 2);
        let out = dbg(&fits);
        assert_eq!(out.len(), LOG_FIELD_MAX_BYTES);
        assert!(!out.ends_with(TRUNCATION_MARKER));
        let over = dbg(&"a".repeat(LOG_FIELD_MAX_BYTES - 1));
        assert!(over.len() <= LOG_FIELD_MAX_BYTES);
        assert!(over.ends_with(TRUNCATION_MARKER));
    }

    #[test]
    fn debug_long_input_closes_quote_before_marker() {
        let out = dbg(&"\x1b".repeat(10_000));
        assert!(out.len() <= LOG_FIELD_MAX_BYTES);
        let quoted = out.strip_suffix(TRUNCATION_MARKER).expect("marker");
        let inner = quoted
            .strip_prefix('"')
            .and_then(|q| q.strip_suffix('"'))
            .expect("opening and closing quote");
        assert!(!inner.is_empty());
        assert_eq!(inner.replace(ESC_SEQ, ""), "");
    }

    #[test]
    fn debug_marker_in_value_differs_from_truncation() {
        // SEC-004: in the Debug form a value ending in the marker text keeps
        // it inside the quotes; a real cut puts it after the closing quote.
        let literal = dbg(&format!("x{TRUNCATION_MARKER}"));
        assert!(literal.ends_with('"'));
    }

    #[test]
    fn debug_lossy_bytes_quoted() {
        assert_eq!(
            format!("{:?}", LogEscaped::lossy(b"a b=\"\xff")),
            r#""a b=\"\xff""#
        );
        let out = format!("{:?}", LogEscaped::lossy(&[0xfe; 2_000]));
        assert!(out.len() <= LOG_FIELD_MAX_BYTES);
        assert!(
            out.strip_suffix(TRUNCATION_MARKER)
                .is_some_and(|q| q.ends_with('"'))
        );
    }

    /// SEC-001 guard: in the files that log peer strings, every structured
    /// `field = LogEscaped(..)` uses the quoted `?` form; `%` is for prose.
    #[test]
    fn structured_fields_use_quoted_form() {
        const BARE_FIELD: &str = concat!("= %", "LogEscaped(");
        for (name, source) in [
            ("server.rs", include_str!("server.rs")),
            ("eap_auth.rs", include_str!("eap_auth.rs")),
            ("radsec.rs", include_str!("radsec.rs")),
            ("proxy/router.rs", include_str!("proxy/router.rs")),
            (
                "proxy/radsec_client.rs",
                include_str!("proxy/radsec_client.rs"),
            ),
        ] {
            assert!(!source.contains(BARE_FIELD), "bare field in {name}");
        }
    }

    /// In these files no structured field at all is written with `%`, so a
    /// value cannot be logged bare by leaving `LogEscaped` out.
    #[test]
    fn backend_and_mgmt_fields_are_never_bare() {
        const BARE: &str = concat!("= ", "%");
        for (name, source) in [
            ("mgmt.rs", include_str!("mgmt.rs")),
            ("ldap_auth.rs", include_str!("ldap_auth.rs")),
            ("postgres_auth.rs", include_str!("postgres_auth.rs")),
            ("backends.rs", include_str!("backends.rs")),
            (
                "accounting/durable.rs",
                include_str!("accounting/durable.rs"),
            ),
            (
                "accounting/postgres.rs",
                include_str!("accounting/postgres.rs"),
            ),
            ("pg_transport/mod.rs", include_str!("pg_transport/mod.rs")),
            (
                "pg_transport/bridge.rs",
                include_str!("pg_transport/bridge.rs"),
            ),
        ] {
            assert!(!source.contains(BARE), "bare field in {name}");
        }
    }

    /// No `error` field of the EAP handler is written with `?` alone, which
    /// escapes but does not bound it.
    #[test]
    fn eap_error_fields_are_bounded() {
        const UNBOUNDED: &str = concat!("error = ?", "e");
        assert!(
            !include_str!("eap_auth.rs").contains(UNBOUNDED),
            "unbounded error in eap_auth.rs"
        );
    }

    #[test]
    fn reexport_still_constructs() {
        assert_eq!(crate::ldap_auth::LogEscaped("x\n").to_string(), r"x\n");
    }
}
