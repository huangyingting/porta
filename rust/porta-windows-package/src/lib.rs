use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest as _, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

const REQUIRED_FILES: [&str; 5] = [
    "porta.exe",
    "flutter_windows.dll",
    "porta_windows.dll",
    "porta-cli.exe",
    "wintun.dll",
];

const REQUIRED_DATA_FILES: [&str; 2] = ["data/icudtl.dat", "data/app.so"];

fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000) prevents following symlinks/junctions.
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} must be a regular non-symlink file", path.display()),
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0x20000 // O_NOFOLLOW on x86_64/aarch64 Linux; verified against symlink_metadata too
    }
    #[cfg(target_os = "macos")]
    {
        0x0100 // O_NOFOLLOW on Darwin
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        0
    }
}

fn validate_zip_name(relative: &Path) -> io::Result<String> {
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("non-UTF-8 filename in {}", relative.display()),
                    )
                })?;
                if text.is_empty()
                    || text == "."
                    || text == ".."
                    || text.contains('\\')
                    || text.contains('/')
                    || text.contains(':')
                    || text.bytes().any(|b| b < 0x20)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsafe archive path component {text:?}"),
                    ));
                }
                parts.push(text);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe archive path {}", relative.display()),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty archive path",
        ));
    }
    Ok(parts.join("/"))
}

fn collect_files(root: &Path, current: &Path, entries: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut children = fs::read_dir(current)?
        .map(|entry| entry.map(|item| item.path()))
        .collect::<io::Result<Vec<_>>>()?;
    children.sort();
    for path in children {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} must not be a symlink", path.display()),
            ));
        }
        if metadata.is_dir() {
            collect_files(root, &path, entries)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
            let _ = validate_zip_name(relative)?;
            entries.push(relative.to_path_buf());
        }
    }
    Ok(())
}

pub fn package_windows(output: &Path, input_directory: &Path) -> io::Result<()> {
    let expected_wintun = std::env::var("PORTA_WINTUN_DLL_SHA256")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    package_windows_with_wintun_sha256(output, input_directory, expected_wintun.as_deref())
}

pub fn package_windows_with_wintun_sha256(
    output: &Path,
    input_directory: &Path,
    expected_wintun_sha256: Option<&str>,
) -> io::Result<()> {
    let data_dir = input_directory.join("data");
    let data_meta = fs::symlink_metadata(&data_dir)
        .map_err(|error| contextual(error, format!("validate {}", data_dir.display())))?;
    if !data_meta.is_dir() || data_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} must be a non-symlink directory", data_dir.display()),
        ));
    }
    let flutter_assets = data_dir.join("flutter_assets");
    let assets_meta = fs::symlink_metadata(&flutter_assets)
        .map_err(|error| contextual(error, format!("validate {}", flutter_assets.display())))?;
    if !assets_meta.is_dir() || assets_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} must be a non-symlink directory",
                flutter_assets.display()
            ),
        ));
    }

    let output_directory = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(output_directory)?;
    let pending = pending_path(output)?;
    if let Ok(canon_in) = fs::canonicalize(input_directory) {
        if let Ok(canon_out_dir) = fs::canonicalize(output_directory) {
            if canon_out_dir.starts_with(&canon_in) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "output archive {} cannot reside inside input directory {}",
                        output.display(),
                        input_directory.display()
                    ),
                ));
            }
        }
    }

    let mut entries = Vec::new();
    collect_files(input_directory, input_directory, &mut entries)?;
    entries.sort();

    // Open and validate every file handle once (no-follow) before writing to
    // prevent post-validation symlink or payload substitution.
    let mut opened: Vec<(String, File)> = Vec::with_capacity(entries.len());
    for relative in &entries {
        let zip_name = validate_zip_name(relative)?;
        let full_path = input_directory.join(relative);
        let file = open_regular_nofollow(&full_path)
            .map_err(|error| contextual(error, format!("open {}", full_path.display())))?;
        let meta = file.metadata()?;
        if (REQUIRED_FILES.contains(&zip_name.as_str())
            || REQUIRED_DATA_FILES.contains(&zip_name.as_str()))
            && meta.len() == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} must be a non-empty regular file", full_path.display()),
            ));
        }
        opened.push((zip_name, file));
    }
    for required in REQUIRED_FILES.into_iter().chain(REQUIRED_DATA_FILES) {
        if !opened.iter().any(|(name, _)| name == required) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing required Windows bundle file {required}"),
            ));
        }
    }

    let result = (|| {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)?;
        let mut archive = ZipWriter::new(file);
        let timestamp = DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(timestamp)
            .unix_permissions(0o755);
        let mut buf = [0_u8; 64 * 1024];
        for (zip_name, mut input) in opened {
            archive.start_file(&zip_name, options)?;
            let mut hasher = (zip_name == "wintun.dll").then(Sha256::new);
            let mut written = 0_u64;
            loop {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                if let Some(h) = hasher.as_mut() {
                    h.update(&buf[..n]);
                }
                archive.write_all(&buf[..n])?;
                written += n as u64;
            }
            if (REQUIRED_FILES.contains(&zip_name.as_str())
                || REQUIRED_DATA_FILES.contains(&zip_name.as_str()))
                && written == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{zip_name} was empty while archiving"),
                ));
            }
            if let (Some(expected), Some(h)) = (expected_wintun_sha256, hasher) {
                let actual = hex::encode(h.finalize());
                if !actual.eq_ignore_ascii_case(expected) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "archived wintun.dll SHA-256 mismatch: got {actual}, want {expected}"
                        ),
                    ));
                }
            }
        }
        let mut file = archive.finish()?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&pending, output)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

fn pending_path(output: &Path) -> io::Result<PathBuf> {
    let file_name = output
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "output ZIP path is invalid"))?;
    for attempt in 0..1000_u16 {
        let candidate = output.with_file_name(format!(
            ".{}.tmp-{}-{attempt}",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a temporary ZIP path",
    ))
}

fn contextual(error: io::Error, context: String) -> io::Error {
    io::Error::new(error.kind(), format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_valid_bundle(root: &Path) {
        for (index, name) in REQUIRED_FILES.into_iter().enumerate() {
            fs::write(root.join(name), format!("file-{index}")).unwrap();
        }
        let data = root.join("data");
        fs::create_dir_all(data.join("flutter_assets")).unwrap();
        fs::write(data.join("icudtl.dat"), "icu-data").unwrap();
        fs::write(data.join("app.so"), "app-binary").unwrap();
        fs::write(data.join("flutter_assets").join("AssetManifest.json"), "{}").unwrap();
    }

    #[test]
    fn creates_a_minimal_deterministic_archive() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        fs::create_dir(&input).unwrap();
        create_valid_bundle(&input);
        let first = directory.path().join("first.zip");
        let second = directory.path().join("second.zip");
        package_windows(&first, &input).unwrap();
        package_windows(&second, &input).unwrap();
        assert_eq!(fs::read(&first).unwrap(), fs::read(&second).unwrap());

        let mut archive = zip::ZipArchive::new(File::open(first).unwrap()).unwrap();
        let mut expected = vec![
            "data/app.so",
            "data/flutter_assets/AssetManifest.json",
            "data/icudtl.dat",
            "flutter_windows.dll",
            "porta-cli.exe",
            "porta.exe",
            "porta_windows.dll",
            "wintun.dll",
        ];
        expected.sort_unstable();
        assert_eq!(archive.len(), expected.len());
        for (index, expected_name) in expected.into_iter().enumerate() {
            let mut entry = archive.by_index(index).unwrap();
            assert_eq!(entry.name().unwrap(), expected_name);
            if cfg!(unix) {
                assert_eq!(entry.unix_mode(), Some(0o100755));
            }
            let mut contents = String::new();
            entry.read_to_string(&mut contents).unwrap();
            assert!(!contents.is_empty());
        }
    }

    #[test]
    fn rejects_missing_data_empty_inputs_wintun_mismatch_and_unsafe_names() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output.zip");
        let error = package_windows(&output, directory.path()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!output.exists());

        // Missing Flutter `data/` directory must be rejected.
        let no_data = directory.path().join("no-data");
        fs::create_dir(&no_data).unwrap();
        for name in REQUIRED_FILES {
            fs::write(no_data.join(name), "ok").unwrap();
        }
        assert_eq!(
            package_windows(&output, &no_data).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!output.exists());

        // Empty required file must be rejected.
        let empty_dir = directory.path().join("empty");
        fs::create_dir(&empty_dir).unwrap();
        create_valid_bundle(&empty_dir);
        fs::write(empty_dir.join("porta.exe"), []).unwrap();
        assert_eq!(
            package_windows(&output, &empty_dir).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Wintun SHA-256 mismatch rejects archiving the tampered payload.
        let good_dir = directory.path().join("good");
        fs::create_dir(&good_dir).unwrap();
        create_valid_bundle(&good_dir);
        let err = package_windows_with_wintun_sha256(
            &output,
            &good_dir,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!output.exists());

        // Backslash/traversal filenames on Unix must be rejected.
        #[cfg(unix)]
        {
            fs::write(good_dir.join(r"..\outside.txt"), "bad").unwrap();
            let err = package_windows(&output, &good_dir).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(!output.exists());
        }
    }
}
