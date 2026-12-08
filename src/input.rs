//! InputQueryHandlerCLI — console prompts for the client ID/key.

use std::io::BufRead;

/// Reads a line from stdin, showing the query prompt (blocking).
pub fn query_string(prompt: &str) -> String {
    eprint!("{}: ", prompt);
    let mut line = String::new();
    let stdin = std::io::stdin();
    let mut guard = stdin.lock();
    if guard.read_line(&mut line).is_ok() {
        line.trim().to_string()
    } else {
        String::new()
    }
}
