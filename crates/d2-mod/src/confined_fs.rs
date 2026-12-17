//! Confined, symlink-safe, non-blocking regular-file opening under a trusted mod directory.
//!
//! Used by both the Wasm `read_mod_file` hostcall and host-side mod file loaders (e.g., mod loot
//! filters) so validation and opening share one handle without a check-then-open race.

use std::fs::File;
use std::path::{Component, Path};

/// Why [`open_confined_file`] refused to open a path under a mod directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfinedOpenError {
    /// Empty path, absolute path, `..`, backslash, NUL, drive/stream colon, or non-normal segment.
    InvalidPath,
    /// The root directory or target file could not be opened.
    NotFound,
    /// The opened handle is not a regular disk file (e.g., directory, FIFO/pipe, device).
    NotRegularFile,
    /// A symlink, junction, reparse point, or path-escape was encountered.
    SymlinkOrEscape,
    /// Other OS error while opening or validating the handle.
    Io,
}

impl std::fmt::Display for ConfinedOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath => f.write_str("path is not a safe relative path inside the mod directory"),
            Self::NotFound => f.write_str("file cannot be opened"),
            Self::NotRegularFile => f.write_str("path is not a regular file"),
            Self::SymlinkOrEscape => f.write_str("path traverses a symlink or resolves outside the mod directory"),
            Self::Io => f.write_str("I/O error validating confined file handle"),
        }
    }
}

impl std::error::Error for ConfinedOpenError {}

/// Validates `rel` as a relative path under `root` and returns an already-opened, handle-validated
/// regular [`File`] without following symlinks or blocking on special files.
///
/// When `allow_cur_dir` is `false`, `.` segments are rejected (used by Wasm `read_mod_file`);
/// when `true`, redundant `./` segments are stripped while `..`, backslashes, NUL, and `:` remain
/// unconditionally forbidden.
pub fn open_confined_file(
    root: &Path,
    rel: &str,
    allow_cur_dir: bool,
) -> Result<File, ConfinedOpenError> {
    if rel.trim().is_empty() || rel.contains(['\\', '\0', ':']) {
        return Err(ConfinedOpenError::InvalidPath);
    }
    let mut parts = Vec::new();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(name) => parts.push(name),
            Component::CurDir if allow_cur_dir => {}
            _ => return Err(ConfinedOpenError::InvalidPath),
        }
    }
    if parts.is_empty() {
        return Err(ConfinedOpenError::InvalidPath);
    }
    let file = open_confined_platform(root, &parts)?;
    let meta = file.metadata().map_err(|_| ConfinedOpenError::Io)?;
    if !meta.is_file() {
        return Err(ConfinedOpenError::NotRegularFile);
    }
    Ok(file)
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
compile_error!("confined_fs needs per-OS open(2) flag values for this Unix target");

#[cfg(unix)]
fn open_confined_platform(
    root: &Path,
    parts: &[&std::ffi::OsStr],
) -> Result<File, ConfinedOpenError> {
    use std::ffi::{CString, c_char, c_int};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    unsafe extern "C" {
        fn openat(dirfd: RawFd, path: *const c_char, flags: c_int, ...) -> c_int;
    }

    const O_RDONLY: c_int = 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(target_os = "macos")]
    const O_NONBLOCK: c_int = 0x4;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_DIRECTORY: c_int = 0o40000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(target_os = "macos")]
    const O_DIRECTORY: c_int = 0x10_0000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_NOFOLLOW: c_int = 0o100000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_NOFOLLOW: c_int = 0o400000;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: c_int = 0x100;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CLOEXEC: c_int = 0o2000000;
    #[cfg(target_os = "macos")]
    const O_CLOEXEC: c_int = 0x100_0000;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ELOOP: i32 = 40;
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    const ENOTDIR: i32 = 20;

    let openat_nofollow = |dir: &OwnedFd, name: &[u8], flags: c_int| -> std::io::Result<OwnedFd> {
        let name = CString::new(name)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: `dir` is a live descriptor and `name` is a NUL-terminated string that outlives the call.
        let fd = unsafe { openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a new owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };

    let root_fd: OwnedFd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY | O_NONBLOCK)
        .open(root)
        .map_err(|_| ConfinedOpenError::NotFound)?
        .into();

    let mut dir = root_fd;
    for (i, part) in parts.iter().enumerate() {
        let leaf = i + 1 == parts.len();
        let flags = if leaf {
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        } else {
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        };
        match openat_nofollow(&dir, part.as_bytes(), flags) {
            Ok(fd) if leaf => return Ok(File::from(fd)),
            Ok(fd) => dir = fd,
            Err(e) => {
                let err = match e.raw_os_error() {
                    Some(ELOOP) => ConfinedOpenError::SymlinkOrEscape,
                    Some(ENOTDIR) if !leaf => {
                        let mut p = root.to_path_buf();
                        for seg in &parts[..=i] {
                            p.push(seg);
                        }
                        if std::fs::symlink_metadata(&p)
                            .is_ok_and(|m| m.file_type().is_symlink())
                        {
                            ConfinedOpenError::SymlinkOrEscape
                        } else {
                            ConfinedOpenError::NotFound
                        }
                    }
                    _ => ConfinedOpenError::NotFound,
                };
                return Err(err);
            }
        }
    }
    Err(ConfinedOpenError::InvalidPath)
}

#[cfg(windows)]
fn open_confined_platform(
    root: &Path,
    parts: &[&std::ffi::OsStr],
) -> Result<File, ConfinedOpenError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;

    const FILE_TYPE_DISK: u32 = 0x0001;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_DEVICE: u32 = 0x40;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_NAME_NORMALIZED: u32 = 0x0;

    unsafe extern "system" {
        fn GetFileType(file: *mut c_void) -> u32;
        fn GetFinalPathNameByHandleW(
            file: *mut c_void,
            buf: *mut u16,
            len: u32,
            flags: u32,
        ) -> u32;
    }

    fn final_path_by_handle(file: &File) -> Result<String, ConfinedOpenError> {
        let handle = file.as_raw_handle();
        // SAFETY: `handle` is an open Win32 handle owned by `file`.
        let needed = unsafe {
            GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, FILE_NAME_NORMALIZED)
        };
        if needed == 0 {
            return Err(ConfinedOpenError::Io);
        }
        let mut buf = vec![0u16; needed as usize];
        // SAFETY: `buf` has capacity `needed` UTF-16 units including the trailing NUL.
        let written = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, FILE_NAME_NORMALIZED)
        };
        if written == 0 || written >= needed {
            return Err(ConfinedOpenError::Io);
        }
        Ok(String::from_utf16_lossy(&buf[..written as usize]))
    }

    // Pin the trusted root directory handle and capture its kernel-normalized path.
    let root_handle = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)
        .map_err(|_| ConfinedOpenError::NotFound)?;
    if !root_handle
        .metadata()
        .map_err(|_| ConfinedOpenError::Io)?
        .is_dir()
    {
        return Err(ConfinedOpenError::NotFound);
    }
    let root_final = final_path_by_handle(&root_handle)?;

    // Fast-fail pre-check for intermediate reparse points, plus construct the joined candidate path.
    let mut joined = root.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        joined.push(part);
        let meta = std::fs::symlink_metadata(&joined).map_err(|_| ConfinedOpenError::NotFound)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(ConfinedOpenError::SymlinkOrEscape);
        }
        if i + 1 == parts.len() && meta.is_dir() {
            return Err(ConfinedOpenError::NotRegularFile);
        }
    }

    // Open the leaf without following a leaf reparse point, then validate the opened handle itself.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&joined)
        .map_err(|_| ConfinedOpenError::NotFound)?;

    // Reject pipes, consoles, and character devices on the opened handle.
    // SAFETY: `file` owns a live Win32 handle.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(ConfinedOpenError::NotRegularFile);
    }

    let meta = file.metadata().map_err(|_| ConfinedOpenError::Io)?;
    let attrs = meta.file_attributes();
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(ConfinedOpenError::SymlinkOrEscape);
    }
    if attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE) != 0 || !meta.is_file() {
        return Err(ConfinedOpenError::NotRegularFile);
    }

    // Verify the opened handle's kernel-resolved path matches `root_final\part1\...\partN`
    // exactly (case-insensitively), closing any intermediate-directory swap race.
    let file_final = final_path_by_handle(&file)?;
    let mut expected = root_final.trim_end_matches('\\').to_owned();
    for part in parts {
        expected.push('\\');
        let seg: Vec<u16> = part.encode_wide().collect();
        expected.push_str(&String::from_utf16_lossy(&seg));
    }
    if !file_final.eq_ignore_ascii_case(&expected)
        && file_final.to_lowercase() != expected.to_lowercase()
    {
        return Err(ConfinedOpenError::SymlinkOrEscape);
    }

    drop(root_handle);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn confined_open_reads_nested_regular_file_and_rejects_escapes_and_dirs() {
        let dir = std::env::temp_dir().join(format!("d2_mod_confined_fs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/data.txt"), b"hello-confined").unwrap();

        let mut file = open_confined_file(&dir, "sub/data.txt", false).unwrap();
        let mut content = String::new();
        file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "hello-confined");

        assert_eq!(
            open_confined_file(&dir, "./sub/data.txt", false).unwrap_err(),
            ConfinedOpenError::InvalidPath
        );
        assert!(open_confined_file(&dir, "./sub/data.txt", true).is_ok());
        assert_eq!(
            open_confined_file(&dir, "../escape.txt", true).unwrap_err(),
            ConfinedOpenError::InvalidPath
        );
        assert_eq!(
            open_confined_file(&dir, "sub\\data.txt", true).unwrap_err(),
            ConfinedOpenError::InvalidPath
        );
        assert_eq!(
            open_confined_file(&dir, "sub/data.txt:stream", true).unwrap_err(),
            ConfinedOpenError::InvalidPath
        );
        assert_eq!(
            open_confined_file(&dir, "sub", true).unwrap_err(),
            ConfinedOpenError::NotRegularFile
        );
        assert_eq!(
            open_confined_file(&dir, "sub/missing.txt", true).unwrap_err(),
            ConfinedOpenError::NotFound
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
