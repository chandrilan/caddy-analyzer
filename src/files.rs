// SPDX-License-Identifier: GPL-3.0-only
//! Private, atomic output-file helpers for sensitive log-derived data.
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

/// Create/truncate an output file with owner-only permissions (0600).
/// Log exports and reputation data can contain client IPs, paths and usernames.
pub(crate) fn create_private_file(path: &str) -> io::Result<File> {
    let file =
        fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path)?;
    // Tighten permissions before truncating an existing, possibly world-readable file.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.set_len(0)?;
    Ok(file)
}

/// Atomically replace a sensitive output file with a new owner-only file.
pub(crate) fn write_private_file(path: &str, contents: &[u8]) -> io::Result<()> {
    let target = PathBuf::from(path);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("output");
    let nonce =
        std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let temporary =
        target.with_file_name(format!(".{}.{}.{}.tmp", name, std::process::id(), nonce));

    let result = (|| {
        let mut file =
            fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, &target)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
