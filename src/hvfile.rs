//! HVFile.java — the cached-file model.

use std::path::PathBuf;

pub const VALID_TYPES: [&str; 8] = ["jpg", "png", "gif", "mp4", "wbm", "wbp", "avf", "jxl"];

#[derive(Clone, Debug, PartialEq)]
pub struct HVFile {
    hash: String,
    size: u64,
    xres: u32,
    yres: u32,
    filetype: String,
}

impl HVFile {
    pub fn get_local_file_path(&self) -> PathBuf {
        let hash = &self.hash;
        crate::settings::with_read(|s| {
            s.cache_dir()
                .join(&hash[0..2])
                .join(&hash[2..4])
                .join(self.get_fileid())
        })
    }

    pub fn get_mime_type(&self) -> &'static str {
        match self.filetype.as_str() {
            "jpg" => "image/jpeg",
            "png" => "image/png",
            "gif" => "image/gif",
            "mp4" => "video/mp4",
            "wbm" => "video/webm",
            "wbp" => "image/webp",
            "avf" => "image/avif",
            "jxl" => "image/jxl",
            _ => "application/octet-stream",
        }
    }

    pub fn get_fileid(&self) -> String {
        if self.xres > 0 {
            format!("{}-{}-{}-{}-{}", self.hash, self.size, self.xres, self.yres, self.filetype)
        } else {
            format!("{}-{}-{}", self.hash, self.size, self.filetype)
        }
    }

    pub fn get_hash(&self) -> &str {
        &self.hash
    }

    pub fn get_size(&self) -> u64 {
        self.size
    }

    pub fn get_type(&self) -> &str {
        &self.filetype
    }

    pub fn get_static_range(&self) -> String {
        self.hash[..4].to_string()
    }

    pub fn from_fileid(fileid: &str) -> Option<HVFile> {
        if !is_valid_fileid(fileid) {
            crate::out::warning(&format!("Invalid fileid \"{}\"", fileid));
            return None;
        }

        let parts: Vec<&str> = fileid.split('-').collect();
        let hash = parts[0].to_string();
        let size = parts[1].parse::<u64>().ok()?;

        let (xres, yres, filetype) = if parts.len() == 3 {
            (0, 0, parts[2].to_string())
        } else {
            (parts[2].parse().ok()?, parts[3].parse().ok()?, parts[4].to_string())
        };

        Some(HVFile { hash, size, xres, yres, filetype })
    }

    /// HVFile.getHVFileFromFile — checks size against the fileid, and optionally
    /// verifies the SHA-1 hash via the validator closure.
    pub fn from_file(path: &PathBuf, verify: Option<&dyn Fn(&PathBuf, &str) -> bool>) -> Option<HVFile> {
        if !path.is_file() {
            return None;
        }

        let fileid = path.file_name()?.to_str()?;

        let hv = HVFile::from_fileid(fileid)?;

        let actual = std::fs::metadata(path).ok()?.len();
        if actual != hv.size {
            return None;
        }

        if let Some(v) = verify {
            if !v(path, &fileid[..40]) {
                return None;
            }
        }

        Some(hv)
    }
}

/// Valid fileids look like either
///   <sha1>-<size>-<xres>-<yres>-<type>  or  <sha1>-<size>-<type>
pub fn is_valid_fileid(fileid: &str) -> bool {
    let parts: Vec<&str> = fileid.split('-').collect();

    if !(parts.len() == 3 || parts.len() == 5) {
        return false;
    }

    if parts[0].len() != 40 || !parts[0].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_alphabetic() || c.is_ascii_digit() || (c as char).is_ascii_lowercase()) {
        return false;
    }
    if !parts[0].chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        return false;
    }

    if !parts[1].chars().all(|c| c.is_ascii_digit()) || parts[1].is_empty() || parts[1].len() > 10 {
        return false;
    }

    if parts.len() == 5 {
        for p in [&parts[2], &parts[3]] {
            if p.is_empty() || p.len() > 5 || !p.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
        }
    }

    let ty = parts[parts.len() - 1];
    VALID_TYPES.contains(&ty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fileids() {
        let f = HVFile::from_fileid("0123456789abcdef0123456789abcdef01234567-123456-800-600-jpg").unwrap();
        assert_eq!(f.get_size(), 123456);
        assert_eq!(f.get_fileid(), "0123456789abcdef0123456789abcdef01234567-123456-800-600-jpg");
        assert_eq!(f.get_static_range(), "0123");
        assert_eq!(f.get_mime_type(), "image/jpeg");

        let g = HVFile::from_fileid("0123456789abcdef0123456789abcdef01234567-99999-wbm").unwrap();
        assert_eq!(g.get_fileid(), "0123456789abcdef0123456789abcdef01234567-99999-wbm");
        assert_eq!(g.get_mime_type(), "video/webm");

        assert!(HVFile::from_fileid("0123456789abcdef0123456789abcdef0123456-123456-jpg").is_none());
        assert!(HVFile::from_fileid("0123456789ABCDEF0123456789abcdef01234567-123456-jpg").is_none());
        assert!(HVFile::from_fileid("0123456789abcdef0123456789abcdef01234567-123456-exe").is_none());
    }
}
