//! Shared helpers, ported from Tools.java (SHA-1, additional-parameter
//! parsing, file utilities) plus small bits of HentaiAtHomeClient.dieWithError.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use sha1::{Digest, Sha1};

/// sha1 of a string, lowercase hex. Args are always constructed as ASCII in
/// the protocol, so we hash the raw bytes of the string like Java does.
pub fn sha1_string(s: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(s.as_bytes());
    hex_encode(&hasher.finalize())
}

pub fn sha1_bytes(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub fn sha1_file(path: &Path) -> Option<String> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            crate::out::warning(&format!("Failed to calculate SHA-1 hash of file {}: {}", path.display(), e));
            return None;
        }
    };

    let mut hasher = Sha1::new();
    let mut buf = vec![0u8; 65536];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) => {
                crate::out::warning(&format!("Failed to calculate SHA-1 hash of file {}: {}", path.display(), e));
                return None;
            }
        }
    }

    Some(hex_encode(&hasher.finalize()))
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn check_and_create_dir(dir: &Path) -> std::io::Result<PathBuf> {
    if dir.is_file() {
        std::fs::remove_file(dir)?;
    }

    if !dir.is_dir() {
        std::fs::create_dir_all(dir)?;
    }

    Ok(dir.to_path_buf())
}

/// Parses the semicolon-separated k=v "additional" parameter used throughout
/// the H@H URL scheme (Tools.parseAdditional).
pub fn parse_additional(additional: &str) -> HashMap<String, String> {
    let mut table = HashMap::new();

    for kv_pair in additional.trim().split(';') {
        // you cannot get k=v with less than a three-characters string
        if kv_pair.len() > 2 {
            if let Some(eq) = kv_pair.find('=') {
                let (k, v) = kv_pair.split_at(eq);
                table.insert(k.trim().to_string(), v[1..].trim().to_string());
            } else {
                crate::out::warning(&format!("Invalid kvPair: {}", kv_pair));
            }
        }
    }

    table
}

/// getfreeSpace() equivalent for the cache/download directories.
pub fn free_space(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let cpath = CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) == 0 {
            Some(st.f_bavail as u64 * st.f_frsize as u64)
        } else {
            None
        }
    }
}

pub fn total_space(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let cpath = CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) == 0 {
            Some(st.f_blocks as u64 * st.f_frsize as u64)
        } else {
            None
        }
    }
}

/// Tools.putStringFileContents
pub fn put_string_file_contents(file: &Path, content: &str) -> std::io::Result<()> {
    std::fs::write(file, content)
}

/// Tools.getStringFileContents
pub fn get_string_file_contents(file: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(file)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_java() {
        // reference: echo -n "test" | sha1sum
        assert_eq!(sha1_string("test"), "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3");
    }

    #[test]
    fn parse_additional_works() {
        let t = parse_additional("keytime=1234567890-abcdeffeed;fileindex=42;xres=org");
        assert_eq!(t.get("keytime").unwrap(), "1234567890-abcdeffeed");
        assert_eq!(t.get("fileindex").unwrap(), "42");
        assert_eq!(t.get("xres").unwrap(), "org");
        assert!(t.get("bad").is_none());
    }
}
