use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

const REQUIRED_FILES: [&str; 5] = [
    "porta.exe",
    "flutter_windows.dll",
    "porta_windows.dll",
    "porta-cli.exe",
    "wintun.dll",
];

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
            entries.push(relative.to_path_buf());
        }
    }
    Ok(())
}

pub fn package_windows(output: &Path, input_directory: &Path) -> io::Result<()> {
    for name in REQUIRED_FILES {
        let path = input_directory.join(name);
        let metadata = fs::metadata(&path)
            .map_err(|error| contextual(error, format!("validate {}", path.display())))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} must be a non-empty regular file", path.display()),
            ));
        }
    }
    let data_dir = input_directory.join("data");
    if data_dir.exists() {
        for rel in ["icudtl.dat", "app.so"] {
            let asset_path = data_dir.join(rel);
            let metadata = fs::metadata(&asset_path)
                .map_err(|error| contextual(error, format!("validate {}", asset_path.display())))?;
            if !metadata.is_file() || metadata.len() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} must be a non-empty regular file", asset_path.display()),
                ));
            }
        }
        let flutter_assets = data_dir.join("flutter_assets");
        let assets_meta = fs::metadata(&flutter_assets)
            .map_err(|error| contextual(error, format!("validate {}", flutter_assets.display())))?;
        if !assets_meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} must be a directory", flutter_assets.display()),
            ));
        }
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
        for relative in &entries {
            let zip_name = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            archive.start_file(&zip_name, options)?;
            let mut input = File::open(input_directory.join(relative))?;
            io::copy(&mut input, &mut archive)?;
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
    use std::io::Read as _;

    use super::*;

    #[test]
    fn creates_a_minimal_deterministic_archive() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        fs::create_dir(&input).unwrap();
        for (index, name) in REQUIRED_FILES.into_iter().enumerate() {
            fs::write(input.join(name), format!("file-{index}")).unwrap();
        }
        let first = directory.path().join("first.zip");
        let second = directory.path().join("second.zip");
        package_windows(&first, &input).unwrap();
        package_windows(&second, &input).unwrap();
        assert_eq!(fs::read(&first).unwrap(), fs::read(&second).unwrap());

        let mut archive = zip::ZipArchive::new(File::open(first).unwrap()).unwrap();
        let mut expected = REQUIRED_FILES.to_vec();
        expected.sort_unstable();
        assert_eq!(archive.len(), expected.len());
        for (index, expected_name) in expected.into_iter().enumerate() {
            let mut entry = archive.by_index(index).unwrap();
            assert_eq!(entry.name().unwrap(), expected_name);
            // zip records the system that wrote the archive. Written on
            // Windows, entries carry DOS attributes, which have no Unix mode.
            if cfg!(unix) {
                assert_eq!(entry.unix_mode(), Some(0o100755));
            }
            let mut contents = String::new();
            entry.read_to_string(&mut contents).unwrap();
            let orig_index = REQUIRED_FILES
                .iter()
                .position(|name| *name == expected_name)
                .unwrap();
            assert_eq!(contents, format!("file-{orig_index}"));
        }
    }

    #[test]
    fn rejects_missing_and_empty_inputs_without_creating_output() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output.zip");
        let error = package_windows(&output, directory.path()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!output.exists());

        for name in REQUIRED_FILES {
            fs::write(directory.path().join(name), []).unwrap();
        }
        let error = package_windows(&output, directory.path()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!output.exists());
    }
}
