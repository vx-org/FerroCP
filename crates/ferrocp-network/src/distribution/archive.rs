//! Standard archive reading, building, inspection and safe extraction.

use super::types::{
    hex_lower, sha256_hex, ArchiveEntry, ArchiveFormat, ArchiveIndex, BundleReceipt, BundleSource,
    DistributionError, FailureKind, VolumeDescriptor, RECEIPT_SCHEMA,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use zstd::stream::read::Decoder as ZstdDecoder;

const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];

/// Inspect a standard archive or a complete set of per-volume ZIPs on disk.
pub fn inspect_archive(path: &Path) -> Result<ArchiveIndex, DistributionError> {
    let format = ArchiveFormat::from_path(path).ok_or_else(|| {
        DistributionError::new(
            FailureKind::InvalidArchive,
            "only .zip, .tar.zst and .tar.gz are supported",
        )
    })?;

    if format == ArchiveFormat::Zip {
        let name = file_name(path)?;
        if has_volume_suffix(&name) {
            let prefix = volume_prefix(&name);
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let mut volumes = Vec::new();
            let mut entries = BTreeMap::new();
            let mut entry_count = 0usize;
            let mut logical_bytes = 0u64;
            for number in 1usize.. {
                let volume_name = format!("{prefix}{number:02}.zip");
                let volume_path = parent.join(&volume_name);
                if !volume_path.is_file() {
                    break;
                }
                let bytes = std::fs::read(&volume_path).map_err(|e| {
                    DistributionError::new(
                        FailureKind::Transport,
                        format!("read {volume_name}: {e}"),
                    )
                })?;
                let file_entries = zip_entries(&bytes)?;
                let mut names = Vec::with_capacity(file_entries.len());
                for entry in file_entries {
                    names.push(entry.path.clone());
                    entry_count += 1;
                    logical_bytes += entry.size;
                    entries.insert(entry.path.clone(), entry);
                }
                volumes.push(VolumeDescriptor {
                    name: volume_name,
                    bytes: bytes.len() as u64,
                    sha256: sha256_hex(&bytes),
                    entries: names,
                });
            }
            if volumes.is_empty() {
                return Err(DistributionError::new(
                    FailureKind::MissingVolume,
                    "no standard ZIP volumes found",
                ));
            }
            return Ok(ArchiveIndex {
                schema: RECEIPT_SCHEMA.to_string(),
                format,
                entry_count,
                logical_bytes,
                entries: entries.into_values().collect(),
                zip64: false,
                volumes,
            });
        }
    }

    let bytes = std::fs::read(path).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read archive: {e}"))
    })?;
    let (entries, zip64) = match format {
        ArchiveFormat::Zip => (zip_entries(&bytes)?, has_zip64_eocd(&bytes)),
        ArchiveFormat::TarZst => (tar_entries(zstd_reader(&bytes[..])?)?, false),
        ArchiveFormat::TarGz => (
            tar_entries(flate2::read::GzDecoder::new(&bytes[..]))?,
            false,
        ),
    };
    let entry_count = entries.len();
    let logical_bytes = entries.iter().map(|e| e.size).sum();
    Ok(ArchiveIndex {
        schema: RECEIPT_SCHEMA.to_string(),
        format,
        entry_count,
        logical_bytes,
        entries,
        zip64,
        volumes: Vec::new(),
    })
}

/// Inspect a standard archive contained entirely in memory.
pub fn inspect_archive_bytes(
    bytes: &[u8],
    format: ArchiveFormat,
) -> Result<ArchiveIndex, DistributionError> {
    let (entries, zip64) = match format {
        ArchiveFormat::Zip => (zip_entries(bytes)?, has_zip64_eocd(bytes)),
        ArchiveFormat::TarZst => (tar_entries(zstd_reader(bytes)?)?, false),
        ArchiveFormat::TarGz => (tar_entries(flate2::read::GzDecoder::new(bytes))?, false),
    };
    let entry_count = entries.len();
    let logical_bytes = entries.iter().map(|e| e.size).sum();
    Ok(ArchiveIndex {
        schema: RECEIPT_SCHEMA.to_string(),
        format,
        entry_count,
        logical_bytes,
        entries,
        zip64,
        volumes: Vec::new(),
    })
}

/// Extract a standard archive or complete volume set into `dest`, refusing unsafe paths.
///
/// `dest` must not already exist or contain entries: no source file is ever
/// overwritten. Files are written to a sibling staging directory and moved
/// into `dest` only after every entry and the expected manifest are verified,
/// so a failed extraction never leaves partial files behind.
pub fn extract_archive(
    archive_path: &Path,
    dest: &Path,
    expected_files: Option<&BTreeMap<String, String>>,
) -> Result<ArchiveIndex, DistributionError> {
    if dest.exists() {
        if !dest.is_dir()
            || std::fs::read_dir(dest)
                .map(|mut entries| entries.next().is_some())
                .unwrap_or(true)
        {
            return Err(DistributionError::new(
                FailureKind::InvalidArchive,
                "extraction destination is not empty; refusing to overwrite",
            ));
        }
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| {
        DistributionError::new(
            FailureKind::Transport,
            format!("create destination parent: {e}"),
        )
    })?;
    let staging = tempfile::Builder::new()
        .prefix(".ferrocp-extract-")
        .tempdir_in(parent)
        .map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("create staging dir: {e}"))
        })?;

    let index = extract_inner(archive_path, staging.path(), expected_files)?;
    if !dest.exists() {
        std::fs::rename(staging.path(), dest).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("publish extraction: {e}"))
        })?;
    } else {
        for entry in std::fs::read_dir(staging.path()).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("read staging dir: {e}"))
        })? {
            let entry = entry.map_err(|e| {
                DistributionError::new(FailureKind::Transport, format!("read staging entry: {e}"))
            })?;
            std::fs::rename(entry.path(), dest.join(entry.file_name())).map_err(|e| {
                DistributionError::new(
                    FailureKind::Transport,
                    format!("publish extracted entry: {e}"),
                )
            })?;
        }
    }
    Ok(index)
}

fn extract_inner(
    archive_path: &Path,
    dest: &Path,
    expected_files: Option<&BTreeMap<String, String>>,
) -> Result<ArchiveIndex, DistributionError> {
    let format = ArchiveFormat::from_path(archive_path).ok_or_else(|| {
        DistributionError::new(FailureKind::InvalidArchive, "unsupported archive extension")
    })?;
    if format == ArchiveFormat::Zip {
        let name = file_name(archive_path)?;
        if has_volume_suffix(&name) {
            let prefix = volume_prefix(&name);
            let parent = archive_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let mut index = ArchiveIndex {
                schema: RECEIPT_SCHEMA.to_string(),
                format,
                entry_count: 0,
                logical_bytes: 0,
                entries: Vec::new(),
                zip64: false,
                volumes: Vec::new(),
            };
            for number in 1usize.. {
                let volume_name = format!("{prefix}{number:02}.zip");
                let volume_path = parent.join(&volume_name);
                if !volume_path.is_file() {
                    break;
                }
                let bytes = std::fs::read(&volume_path).map_err(|e| {
                    DistributionError::new(
                        FailureKind::Transport,
                        format!("read {volume_name}: {e}"),
                    )
                })?;
                let entries = zip_entries(&bytes)?;
                let mut names = Vec::with_capacity(entries.len());
                for entry in entries {
                    validate_relative_path(&entry.path)?;
                    check_expected(entry.path.clone(), &entry.sha256, expected_files)?;
                    let out = safe_dest(dest, &entry.path)?;
                    std::fs::create_dir_all(out.parent().unwrap_or(dest)).map_err(|e| {
                        DistributionError::new(FailureKind::Transport, format!("mkdir: {e}"))
                    })?;
                    extract_zip_member(&bytes, &entry.path, &out)?;
                    names.push(entry.path.clone());
                    index.entries.push(entry);
                }
                index.entry_count += names.len();
                index.volumes.push(VolumeDescriptor {
                    name: volume_name,
                    bytes: bytes.len() as u64,
                    sha256: sha256_hex(&bytes),
                    entries: names,
                });
            }
            index.logical_bytes = index.entries.iter().map(|e| e.size).sum();
            index.entries.sort_by(|a, b| a.path.cmp(&b.path));
            check_complete(expected_files, &index)?;
            return Ok(index);
        }
    }

    let bytes = std::fs::read(archive_path).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read archive: {e}"))
    })?;
    let mut index = match format {
        ArchiveFormat::Zip => {
            let entries = zip_entries(&bytes)?;
            let index = ArchiveIndex {
                schema: RECEIPT_SCHEMA.to_string(),
                format,
                entry_count: entries.len(),
                logical_bytes: entries.iter().map(|e| e.size).sum(),
                entries,
                zip64: has_zip64_eocd(&bytes),
                volumes: Vec::new(),
            };
            for entry in &index.entries {
                validate_relative_path(&entry.path)?;
                check_expected(entry.path.clone(), &entry.sha256, expected_files)?;
                let out = safe_dest(dest, &entry.path)?;
                std::fs::create_dir_all(out.parent().unwrap_or(dest)).map_err(|e| {
                    DistributionError::new(FailureKind::Transport, format!("mkdir: {e}"))
                })?;
                extract_zip_member(&bytes, &entry.path, &out)?;
            }
            index
        }
        ArchiveFormat::TarZst => {
            let decoder = zstd_reader(&bytes[..])?;
            extract_tar(decoder, format, dest, expected_files)?
        }
        ArchiveFormat::TarGz => {
            let decoder = flate2::read::GzDecoder::new(&bytes[..]);
            extract_tar(decoder, format, dest, expected_files)?
        }
    };
    check_complete(expected_files, &index)?;
    index.entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(index)
}

fn check_complete(
    expected_files: Option<&BTreeMap<String, String>>,
    index: &ArchiveIndex,
) -> Result<(), DistributionError> {
    if let Some(expected) = expected_files {
        let found: BTreeMap<&str, &str> = index
            .entries
            .iter()
            .map(|e| (e.path.as_str(), e.sha256.as_str()))
            .collect();
        if found.len() != index.entries.len() {
            return Err(DistributionError::new(
                FailureKind::InvalidArchive,
                "archive contains duplicate entry paths",
            ));
        }
        let expected_map: BTreeMap<&str, &str> = expected
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if found != expected_map {
            return Err(DistributionError::new(
                FailureKind::MissingVolume,
                "extracted file set does not match the expected file manifest",
            ));
        }
    }
    Ok(())
}

fn check_expected(
    path: String,
    sha256: &str,
    expected_files: Option<&BTreeMap<String, String>>,
) -> Result<(), DistributionError> {
    if let Some(expected) = expected_files {
        match expected.get(&path) {
            Some(want) if want == sha256 => Ok(()),
            Some(_) => Err(DistributionError::new(
                FailureKind::ArchiveDigest,
                format!("extracted content hash mismatch for {path}"),
            )),
            None => Err(DistributionError::new(
                FailureKind::InvalidArchive,
                format!("unexpected entry {path} in archive"),
            )),
        }
    } else {
        Ok(())
    }
}

fn extract_zip_member(archive: &[u8], name: &str, out: &Path) -> Result<(), DistributionError> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive)).map_err(|e| {
        DistributionError::new(FailureKind::InvalidArchive, format!("open ZIP: {e}"))
    })?;
    let mut member = zip.by_name(name).map_err(|e| {
        DistributionError::new(
            FailureKind::InvalidArchive,
            format!("read ZIP entry {name}: {e}"),
        )
    })?;
    let mut file = File::create(out).map_err(|e| {
        DistributionError::new(
            FailureKind::Transport,
            format!("create {}: {e}", out.display()),
        )
    })?;
    std::io::copy(&mut member, &mut file).map_err(|e| {
        DistributionError::new(
            FailureKind::InvalidArchive,
            format!("decompress {name}: {e}"),
        )
    })?;
    Ok(())
}

fn extract_tar<R: Read>(
    reader: R,
    format: ArchiveFormat,
    dest: &Path,
    expected_files: Option<&BTreeMap<String, String>>,
) -> Result<ArchiveIndex, DistributionError> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive.entries().map_err(|e| {
        DistributionError::new(
            FailureKind::InvalidArchive,
            format!("read tar entries: {e}"),
        )
    })?;
    let mut index = ArchiveIndex {
        schema: RECEIPT_SCHEMA.to_string(),
        format,
        entry_count: 0,
        logical_bytes: 0,
        entries: Vec::new(),
        zip64: false,
        volumes: Vec::new(),
    };
    for entry in entries {
        let mut entry = entry.map_err(|e| {
            DistributionError::new(FailureKind::InvalidArchive, format!("read tar entry: {e}"))
        })?;
        let path = entry.path().map_err(|e| {
            DistributionError::new(FailureKind::InvalidArchive, format!("tar path: {e}"))
        })?;
        let path = path.to_string_lossy().replace('\\', "/");
        validate_relative_path(&path)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let mut hasher = Sha256::new();
        let out = safe_dest(dest, &path)?;
        std::fs::create_dir_all(out.parent().unwrap_or(dest))
            .map_err(|e| DistributionError::new(FailureKind::Transport, format!("mkdir: {e}")))?;
        let mut file = File::create(&out).map_err(|e| {
            DistributionError::new(
                FailureKind::Transport,
                format!("create extracted file: {e}"),
            )
        })?;
        let mut buffer = vec![0u8; 128 * 1024];
        loop {
            let read = entry.read(&mut buffer).map_err(|e| {
                DistributionError::new(
                    FailureKind::InvalidArchive,
                    format!("decompress {path}: {e}"),
                )
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            std::io::Write::write_all(&mut file, &buffer[..read]).map_err(|e| {
                DistributionError::new(FailureKind::Transport, format!("write extracted file: {e}"))
            })?;
        }
        let size = entry.size();
        let sha256 = hex_lower(&hasher.finalize());
        check_expected(path.clone(), &sha256, expected_files)?;
        index.entries.push(ArchiveEntry { path, size, sha256 });
        index.entry_count += 1;
        index.logical_bytes += size;
    }
    Ok(index)
}

/// Build a standard ZIP (or ZIP64 when needed) from explicit source files to a staging path.
pub fn build_zip_sources(
    sources: &[BundleSource],
    staging_file: &Path,
) -> Result<BundleReceipt, DistributionError> {
    if sources.is_empty() {
        return Err(DistributionError::new(
            FailureKind::InvalidArchive,
            "bundle source list is empty",
        ));
    }
    if let Some(parent) = staging_file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("create staging dir: {e}"))
        })?;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = Vec::with_capacity(sources.len());
    for source in sources {
        validate_relative_path(&source.relative_path)?;
        if !seen.insert(source.relative_path.clone()) {
            return Err(DistributionError::new(
                FailureKind::InvalidArchive,
                format!("duplicate archive path {}", source.relative_path),
            ));
        }
        let bytes = std::fs::read(&source.source_path).map_err(|e| {
            DistributionError::new(
                FailureKind::MissingVolume,
                format!("read source {}: {e}", source.source_path.display()),
            )
        })?;
        checked.push((source.relative_path.clone(), bytes));
    }
    checked.sort_by(|a, b| a.0.cmp(&b.0));

    let file = File::create(staging_file).map_err(|e| {
        DistributionError::new(
            FailureKind::Transport,
            format!("create staging archive: {e}"),
        )
    })?;
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    let mut files = BTreeMap::new();
    let mut logical_bytes = 0u64;
    for (relative_path, bytes) in &checked {
        writer.start_file(relative_path, options).map_err(|e| {
            DistributionError::new(
                FailureKind::InvalidArchive,
                format!("start {relative_path}: {e}"),
            )
        })?;
        std::io::Write::write_all(&mut writer, bytes).map_err(|e| {
            DistributionError::new(
                FailureKind::InvalidArchive,
                format!("write {relative_path}: {e}"),
            )
        })?;
        files.insert(relative_path.clone(), sha256_hex(bytes));
        logical_bytes += bytes.len() as u64;
    }
    writer.finish().map_err(|e| {
        DistributionError::new(FailureKind::InvalidArchive, format!("finalize ZIP: {e}"))
    })?;

    let bytes = std::fs::read(staging_file).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read staged archive: {e}"))
    })?;
    let index = inspect_archive_bytes(&bytes, ArchiveFormat::Zip)?;
    if index.entries.len() != files.len() {
        return Err(DistributionError::new(
            FailureKind::InvalidArchive,
            "staged archive entry count mismatch",
        ));
    }
    Ok(BundleReceipt {
        schema: RECEIPT_SCHEMA.to_string(),
        format: ArchiveFormat::Zip,
        file_name: file_name(staging_file)?,
        bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        file_count: files.len(),
        logical_bytes,
        files,
        volumes: Vec::new(),
    })
}

/// Build a set of complete, independently readable standard ZIP volumes.
pub fn build_zip_volumes(
    sources: &[BundleSource],
    staging_dir: &Path,
    volume_prefix: &str,
    max_entries_per_volume: usize,
) -> Result<BundleReceipt, DistributionError> {
    if sources.is_empty() || max_entries_per_volume == 0 {
        return Err(DistributionError::new(
            FailureKind::InvalidCheckpoint,
            "sources and max_entries_per_volume must be non-zero",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = Vec::with_capacity(sources.len());
    for source in sources {
        validate_relative_path(&source.relative_path)?;
        if !seen.insert(source.relative_path.clone()) {
            return Err(DistributionError::new(
                FailureKind::InvalidArchive,
                format!("duplicate archive path {}", source.relative_path),
            ));
        }
        let bytes = std::fs::read(&source.source_path).map_err(|e| {
            DistributionError::new(
                FailureKind::MissingVolume,
                format!("read source {}: {e}", source.source_path.display()),
            )
        })?;
        checked.push((source.relative_path.clone(), bytes));
    }
    checked.sort_by(|a, b| a.0.cmp(&b.0));

    std::fs::create_dir_all(staging_dir).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("create staging dir: {e}"))
    })?;
    for existing in std::fs::read_dir(staging_dir).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read staging dir: {e}"))
    })? {
        let entry = existing.map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("read staging entry: {e}"))
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(volume_prefix) && name.ends_with(".zip") {
            return Err(DistributionError::new(
                FailureKind::InvalidCheckpoint,
                "staging directory already contains volumes with this prefix",
            ));
        }
    }

    let mut files = BTreeMap::new();
    let mut volumes = Vec::new();
    let mut logical_bytes = 0u64;
    for (chunk_index, chunk) in checked.chunks(max_entries_per_volume).enumerate() {
        let name = format!("{volume_prefix}{:02}.zip", chunk_index + 1);
        let path = staging_dir.join(&name);
        let file = File::create(&path).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("create {name}: {e}"))
        })?;
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut names = Vec::with_capacity(chunk.len());
        for (relative_path, bytes) in chunk {
            writer.start_file(relative_path, options).map_err(|e| {
                DistributionError::new(
                    FailureKind::InvalidArchive,
                    format!("start {relative_path}: {e}"),
                )
            })?;
            std::io::Write::write_all(&mut writer, bytes).map_err(|e| {
                DistributionError::new(
                    FailureKind::InvalidArchive,
                    format!("write {relative_path}: {e}"),
                )
            })?;
            files.insert(relative_path.clone(), sha256_hex(bytes));
            names.push(relative_path.clone());
            logical_bytes += bytes.len() as u64;
        }
        writer.finish().map_err(|e| {
            DistributionError::new(FailureKind::InvalidArchive, format!("finalize {name}: {e}"))
        })?;
        let volume_bytes = std::fs::read(&path).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("read {name}: {e}"))
        })?;
        volumes.push(VolumeDescriptor {
            name,
            bytes: volume_bytes.len() as u64,
            sha256: sha256_hex(&volume_bytes),
            entries: names,
        });
    }
    Ok(BundleReceipt {
        schema: RECEIPT_SCHEMA.to_string(),
        format: ArchiveFormat::Zip,
        file_name: format!("{volume_prefix}01.zip"),
        bytes: volumes.iter().map(|v| v.bytes).sum(),
        sha256: volumes
            .iter()
            .map(|v| v.sha256.as_str())
            .collect::<Vec<_>>()
            .join(":"),
        file_count: files.len(),
        logical_bytes,
        files,
        volumes,
    })
}

/// Publish a fully verified staging file to a final destination using atomic rename.
pub fn publish_verified_file(
    staging_file: &Path,
    final_file: &Path,
    expected_sha256: &str,
) -> Result<BundleReceipt, DistributionError> {
    let bytes = std::fs::read(staging_file).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read staged archive: {e}"))
    })?;
    let actual = sha256_hex(&bytes);
    if !super::types::digest_matches(expected_sha256, &actual)? {
        return Err(DistributionError::new(
            FailureKind::ArchiveDigest,
            "staged archive digest mismatch; refusing publication",
        ));
    }
    let index = inspect_archive_bytes(&bytes, ArchiveFormat::Zip)?;
    if index.entries.is_empty() {
        return Err(DistributionError::new(
            FailureKind::InvalidArchive,
            "staged archive has no entries; refusing publication",
        ));
    }
    if let Some(parent) = final_file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("create publish dir: {e}"))
        })?;
    }
    std::fs::rename(staging_file, final_file).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("publish archive: {e}"))
    })?;
    Ok(BundleReceipt {
        schema: RECEIPT_SCHEMA.to_string(),
        format: ArchiveFormat::Zip,
        file_name: file_name(final_file)?,
        bytes: bytes.len() as u64,
        sha256: actual,
        file_count: index.entries.len(),
        logical_bytes: index.logical_bytes,
        files: index
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.sha256.clone()))
            .collect(),
        volumes: Vec::new(),
    })
}

/// Verify every required volume exists and matches its expected SHA256.
pub fn verify_volumes(dir: &Path, volumes: &[VolumeDescriptor]) -> Result<(), DistributionError> {
    if volumes.is_empty() {
        return Err(DistributionError::new(
            FailureKind::MissingVolume,
            "no volumes specified",
        ));
    }
    for volume in volumes {
        if volume.name.contains('/')
            || volume.name.contains('\\')
            || volume.name.contains('\0')
            || volume.name == "."
            || volume.name == ".."
            || Path::new(&volume.name).is_absolute()
        {
            return Err(DistributionError::new(
                FailureKind::InvalidArchive,
                format!("unsafe volume name {}", volume.name),
            ));
        }
        let path = dir.join(&volume.name);
        if !path.is_file() {
            return Err(DistributionError::new(
                FailureKind::MissingVolume,
                format!("missing volume {}", volume.name),
            ));
        }
        let bytes = std::fs::read(&path).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("read {}: {e}", volume.name))
        })?;
        let actual = sha256_hex(&bytes);
        if !super::types::digest_matches(&volume.sha256, &actual)? {
            return Err(DistributionError::new(
                FailureKind::CorruptVolume,
                format!("corrupt volume {}", volume.name),
            ));
        }
    }
    Ok(())
}

fn zip_entries(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, DistributionError> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| {
        DistributionError::new(FailureKind::InvalidArchive, format!("open ZIP: {e}"))
    })?;
    let mut entries = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| {
            DistributionError::new(
                FailureKind::InvalidArchive,
                format!("read ZIP index {index}: {e}"),
            )
        })?;
        if !entry.is_file() {
            continue;
        }
        let path = entry
            .name()
            .map_err(|e| {
                DistributionError::new(FailureKind::InvalidArchive, format!("ZIP entry name: {e}"))
            })?
            .replace('\\', "/");
        validate_relative_path(&path)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 128 * 1024];
        loop {
            let read = entry.read(&mut buffer).map_err(|e| {
                DistributionError::new(FailureKind::InvalidArchive, format!("read {path}: {e}"))
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        entries.push(ArchiveEntry {
            path,
            size: entry.size(),
            sha256: hex_lower(&hasher.finalize()),
        });
    }
    Ok(entries)
}

fn zstd_reader(
    bytes: &[u8],
) -> Result<ZstdDecoder<'static, std::io::Cursor<Vec<u8>>>, DistributionError> {
    ZstdDecoder::with_buffer(std::io::Cursor::new(bytes.to_vec())).map_err(|e| {
        DistributionError::new(FailureKind::InvalidArchive, format!("open zstd frame: {e}"))
    })
}

fn tar_entries<R: Read>(reader: R) -> Result<Vec<ArchiveEntry>, DistributionError> {
    let mut archive = tar::Archive::new(reader);
    let raw = archive.entries().map_err(|e| {
        DistributionError::new(
            FailureKind::InvalidArchive,
            format!("read tar entries: {e}"),
        )
    })?;
    let mut entries = Vec::new();
    for entry in raw {
        let mut entry = entry.map_err(|e| {
            DistributionError::new(FailureKind::InvalidArchive, format!("read tar entry: {e}"))
        })?;
        let path = entry.path().map_err(|e| {
            DistributionError::new(FailureKind::InvalidArchive, format!("tar path: {e}"))
        })?;
        let path = path.to_string_lossy().replace('\\', "/");
        validate_relative_path(&path)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 128 * 1024];
        loop {
            let read = entry.read(&mut buffer).map_err(|e| {
                DistributionError::new(FailureKind::InvalidArchive, format!("read {path}: {e}"))
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        entries.push(ArchiveEntry {
            path,
            size: entry.size(),
            sha256: hex_lower(&hasher.finalize()),
        });
    }
    Ok(entries)
}

fn has_zip64_eocd(bytes: &[u8]) -> bool {
    // A ZIP64 EOCD record is 56 bytes plus its 20-byte locator followed by
    // the 22-byte standard EOCD; scan the tail for its signature.
    let tail = bytes.len().saturating_sub(64 * 1024);
    bytes[tail..]
        .windows(4)
        .any(|window| window == ZIP64_EOCD_SIG)
}

/// Only an explicit `01` first volume (or a caller-supplied volume name in a
/// numbered set) enters the volume-set path; ordinary digit-suffixed ZIP names
/// such as `archive_zip64.zip` or `release_2026.zip` stay single archives.
fn has_volume_suffix(name: &str) -> bool {
    volume_split(name).is_some()
}

fn volume_split(name: &str) -> Option<usize> {
    let stem = name.strip_suffix(".zip")?;
    if stem.len() < 3 || !stem.ends_with("01") {
        return None;
    }
    let split = stem.len() - 2;
    // Require a separator (or a bare `01` stem) so ordinary names such as
    // `archive_zip64.zip` or `release_2026.zip` remain single archives.
    match stem[..split].chars().last() {
        None => Some(split),
        Some(c) if !c.is_ascii_alphanumeric() => Some(split),
        _ => None,
    }
}

fn volume_prefix(name: &str) -> String {
    match volume_split(name) {
        Some(start) => {
            let stem = name.strip_suffix(".zip").unwrap_or(name);
            stem[..start].to_string()
        }
        None => name.strip_suffix(".zip").unwrap_or(name).to_string(),
    }
}

fn validate_relative_path(path: &str) -> Result<(), DistributionError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || Path::new(path).is_absolute()
    {
        return Err(DistributionError::new(
            FailureKind::InvalidArchive,
            format!("unsafe archive entry path: {path}"),
        ));
    }
    Ok(())
}

fn safe_dest(dest: &Path, relative: &str) -> Result<PathBuf, DistributionError> {
    let mut out = dest.to_path_buf();
    for part in relative.split('/') {
        out.push(part);
    }
    if !out.starts_with(dest) {
        return Err(DistributionError::new(
            FailureKind::InvalidArchive,
            format!("archive entry escapes destination: {relative}"),
        ));
    }
    Ok(out)
}

fn file_name(path: &Path) -> Result<String, DistributionError> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            DistributionError::new(FailureKind::InvalidArchive, "archive path has no file name")
        })
}
