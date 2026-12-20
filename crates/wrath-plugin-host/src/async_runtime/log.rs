//! `ctx.log.{warn,info,debug}(text)`: short, rate-limited, redacted lines in the hub's log.
//! A plugin cannot flood the log, write control characters into it, or print an obvious
//! credential it happened to receive in an error message or URL.

use super::{HostResult, V};
use parking_lot::Mutex;
use psychoscript::HostFunction;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The longest line, in bytes, after cleaning.
pub(crate) const MAX_LOG_BYTES: usize = 256;
/// Lines one plugin may write per second; the rest are dropped.
pub(crate) const LOG_LINES_PER_SEC: u32 = 16;
/// Lines an offline run keeps for its report.
pub(crate) const MAX_LOG_SINK: usize = 64;
/// Input looked at before cleaning, so a huge string costs little.
const MAX_INPUT_BYTES: usize = 4096;
const REDACTED: &str = "[redacted]";
const SCHEMES: [&str; 2] = ["bearer ", "basic "];
const KEYS: [&str; 10] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "authorization",
    "signature",
];

/// Where an offline run collects the lines a plugin writes.
pub type LogSink = Arc<Mutex<Vec<String>>>;

struct Window {
    start: Instant,
    count: u32,
}

impl Window {
    fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.start) >= Duration::from_secs(1) {
            self.start = now;
            self.count = 0;
        }
        if self.count >= LOG_LINES_PER_SEC {
            return false;
        }
        self.count += 1;
        true
    }
}

pub(super) fn bind(plugin: &str, sink: Option<LogSink>) -> V {
    let window = Arc::new(Mutex::new(Window {
        start: Instant::now(),
        count: 0,
    }));
    V::object(["warn", "info", "debug"].map(|level| {
        let plugin = plugin.to_string();
        let sink = sink.clone();
        let window = window.clone();
        let f = HostFunction::new(move |args, _| -> HostResult {
            let Some(message) = args.first().and_then(coerce).map(|t| clean(&t)) else {
                return Ok(V::Undefined);
            };
            if message.is_empty() || !window.lock().allow(Instant::now()) {
                return Ok(V::Undefined);
            }
            match level {
                "warn" => tracing::warn!(plugin = %plugin, "{message}"),
                "info" => tracing::info!(plugin = %plugin, "{message}"),
                _ => tracing::debug!(plugin = %plugin, "{message}"),
            }
            if let Some(sink) = &sink {
                let mut lines = sink.lock();
                if lines.len() < MAX_LOG_SINK {
                    lines.push(format!("{level}: {message}"));
                }
            }
            Ok(V::Undefined)
        });
        (level, V::from(f))
    }))
}

/// Text as given; numbers, booleans and plain data as JSON; anything else is ignored.
fn coerce(value: &V) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    match value.to_json()? {
        serde_json::Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// One line: no control characters, credentials replaced, at most `MAX_LOG_BYTES` bytes.
pub(crate) fn clean(text: &str) -> String {
    let text = &text[..floor_boundary(text, MAX_INPUT_BYTES)];
    let flat: String = text
        .chars()
        .filter_map(|c| match c {
            '\r' | '\n' | '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    let redacted = redact(flat.trim());
    let line = redacted.trim();
    line[..floor_boundary(line, MAX_LOG_BYTES)].trim_end().to_string()
}

fn floor_boundary(text: &str, max: usize) -> usize {
    if text.len() <= max {
        return text.len();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn ends_value(c: char) -> bool {
    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\'' | '}' | ')' | ']' | '>')
}

/// The end of the value that starts at `from`.
fn value_end(text: &str, from: usize) -> usize {
    text[from..]
        .char_indices()
        .find(|&(_, c)| ends_value(c))
        .map_or(text.len(), |(i, _)| from + i)
}

/// A plain word after `basic` or `bearer` is prose; a token has a digit, a symbol or length.
fn looks_like_credential(value: &str) -> bool {
    value.len() >= 20 || value.chars().any(|c| !c.is_alphabetic())
}

fn skip(text: &str, from: usize, chars: &[char]) -> usize {
    text[from..]
        .char_indices()
        .find(|&(_, c)| !chars.contains(&c))
        .map_or(text.len(), |(i, _)| from + i)
}

/// After a key: an optional closing quote, `=` or `:`, spaces and an opening quote.
fn key_value(text: &str, after: usize) -> Option<usize> {
    let at = skip(text, after, &['"', '\'']);
    let at = skip(text, at, &[' ']);
    let rest = &text[at..];
    if !(rest.starts_with('=') || rest.starts_with(':')) {
        return None;
    }
    let at = skip(text, at + 1, &[' ']);
    Some(skip(text, at, &['"', '\'']))
}

/// Replaces the value after `Bearer`, `Basic`, `password=`, `token:` and the like.
pub(crate) fn redact(text: &str) -> String {
    // ASCII lowercasing keeps every byte offset, so indexes into `lower` fit `text`.
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    'scan: while at < text.len() {
        let word_start = !text[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if word_start {
            for scheme in SCHEMES {
                if lower[at..].starts_with(scheme) {
                    let start = skip(text, at + scheme.len(), &[' ']);
                    let end = value_end(text, start);
                    if looks_like_credential(&text[start..end]) {
                        out.push_str(&text[at..start]);
                        out.push_str(REDACTED);
                        at = end;
                        continue 'scan;
                    }
                }
            }
        }
        for key in KEYS {
            if !lower[at..].starts_with(key) {
                continue;
            }
            let Some(mut start) = key_value(text, at + key.len()) else {
                continue;
            };
            // After a key, `Bearer x` is a credential however short or plain `x` is.
            if let Some(scheme) = SCHEMES.iter().find(|s| lower[start..].starts_with(*s)) {
                start = skip(text, start + scheme.len(), &[' ']);
            }
            let end = value_end(text, start);
            if end > start {
                out.push_str(&text[at..start]);
                out.push_str(REDACTED);
                at = end;
                continue 'scan;
            }
        }
        let Some(c) = text[at..].chars().next() else {
            break;
        };
        out.push(c);
        at += c.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_redacted() {
        assert_eq!(
            redact("got Bearer secret123 back"),
            "got Bearer [redacted] back"
        );
        assert_eq!(redact("basic YWxhZGRpbg=="), "basic [redacted]");
        assert_eq!(redact("GET /x?token=abc&n=1"), "GET /x?token=[redacted]&n=1");
        assert_eq!(
            redact(r#"{"password": "hunter2"}"#),
            r#"{"password": "[redacted]"}"#
        );
        assert_eq!(
            redact("Authorization: Bearer abc"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(
            redact("api_key=k1 access_token=t2"),
            "api_key=[redacted] access_token=[redacted]"
        );
        assert_eq!(redact("the token expired"), "the token expired");
        assert_eq!(redact("a basic check failed"), "a basic check failed");
        assert_eq!(redact("Bearer eyJhbGciOi.x.y"), "Bearer [redacted]");
    }

    #[test]
    fn lines_are_flat_and_bounded() {
        assert_eq!(clean(" a\r\nb\tc\u{7}d "), "a  b cd");
        let long = "é".repeat(400);
        let line = clean(&long);
        assert!(line.len() <= MAX_LOG_BYTES && line.chars().all(|c| c == 'é'));
    }

    #[test]
    fn the_window_drops_a_burst() {
        let now = Instant::now();
        let mut window = Window { start: now, count: 0 };
        let allowed = (0..40).filter(|_| window.allow(now)).count();
        assert_eq!(allowed, LOG_LINES_PER_SEC as usize);
        assert!(window.allow(now + Duration::from_secs(1)));
    }
}