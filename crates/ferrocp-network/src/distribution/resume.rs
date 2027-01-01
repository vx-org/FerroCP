//! Bounded, restart-safe HTTP byte-range delivery with typed progress and receipts.

use super::archive::inspect_archive_bytes;
use super::checkpoint::{chunk_digest_matches, load_checkpoint, save_checkpoint, RangeCheckpoint};
use super::http::{get_range, probe_size};
use super::types::{
    into_error, parse_sha256, progress, ArchiveFormat, DeliveryReceipt, DistributionError,
    FailureKind, TransferPhase, TransferProgress, DEFAULT_CHUNK_BYTES, DEFAULT_HTTP_TIMEOUT,
    RECEIPT_SCHEMA,
};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Configuration for one resumable HTTP delivery.
pub struct RangeTransferConfig {
    /// Local HTTP/1.1 address such as a loopback `host:port`.
    pub addr: String,
    /// Request path such as `/archive_zip64_explicit.zip`.
    pub request_path: String,
    /// Published file name bound to the checkpoint and receipt.
    pub file_name: String,
    /// Expected lower-case hex SHA256 of the complete archive.
    pub expected_sha256: String,
    /// Directory for durable checkpoints and staged bytes.
    pub work_dir: PathBuf,
    /// Directory receiving the fully verified publication.
    pub publish_dir: PathBuf,
    /// Byte-range unit (512 KiB by default).
    pub chunk_bytes: u64,
    /// HTTP connect/read timeout.
    pub timeout: Duration,
    /// Stop after this many newly fetched chunks (used to test disconnect/reopen).
    pub max_download_chunks: Option<usize>,
    /// Called for each typed progress event; errors from the callback are ignored.
    pub on_progress: Option<Box<dyn Fn(TransferProgress) + Send + Sync>>,
}

impl RangeTransferConfig {
    /// Create a configuration with the documented default range unit and timeout.
    pub fn new(
        addr: impl Into<String>,
        request_path: impl Into<String>,
        file_name: impl Into<String>,
        expected_sha256: impl Into<String>,
        work_dir: impl Into<PathBuf>,
        publish_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            addr: addr.into(),
            request_path: request_path.into(),
            file_name: file_name.into(),
            expected_sha256: expected_sha256.into(),
            work_dir: work_dir.into(),
            publish_dir: publish_dir.into(),
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_download_chunks: None,
            on_progress: None,
        }
    }
}

/// Run one bounded delivery attempt, reusing a valid checkpoint when present.
///
/// Returns `Ok(None)` when `max_download_chunks` stops the run before all bytes
/// are verified (an interrupt, not a failure); the checkpoint remains on disk
/// so a later call resumes from the exact verified ranges. Publication happens
/// only after validated `Content-Range` responses, per-chunk SHA256 checks and
/// a full-archive SHA256 check.
pub async fn run_range_transfer(
    config: &RangeTransferConfig,
) -> Result<Option<DeliveryReceipt>, DistributionError> {
    parse_sha256(&config.expected_sha256)?;
    std::fs::create_dir_all(&config.work_dir).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("create work dir: {e}"))
    })?;
    validate_single_file_name(&config.file_name)?;
    let checkpoint_path = config
        .work_dir
        .join(format!("{}.checkpoint.json", config.file_name));
    let staged_path = config
        .work_dir
        .join(format!("{}.partial", config.file_name));

    let mut checkpoint = match load_checkpoint(&checkpoint_path)? {
        Some(existing) => {
            if existing.file_name != config.file_name
                || !super::types::digest_matches(
                    &existing.expected_sha256,
                    &config.expected_sha256,
                )?
            {
                return Err(DistributionError::new(
                    FailureKind::InvalidCheckpoint,
                    "checkpoint does not match the requested file and digest",
                ));
            }
            let declared = probe_size(&config.addr, &config.request_path, config.timeout).await?;
            if existing.total_bytes != declared {
                return Err(DistributionError::new(
                    FailureKind::InvalidCheckpoint,
                    "checkpoint size does not match the remote archive size",
                ));
            }
            existing
        }
        None => {
            let total_bytes =
                probe_size(&config.addr, &config.request_path, config.timeout).await?;
            let fresh = RangeCheckpoint::new(
                config.file_name.clone(),
                config.expected_sha256.clone(),
                total_bytes,
                config.chunk_bytes,
            )?;
            let staged = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&staged_path)
                .map_err(|e| {
                    DistributionError::new(
                        FailureKind::Transport,
                        format!("create staged file: {e}"),
                    )
                })?;
            staged.set_len(total_bytes).map_err(|e| {
                DistributionError::new(FailureKind::Transport, format!("size staged file: {e}"))
            })?;
            drop(staged);
            save_checkpoint(&checkpoint_path, &fresh)?;
            fresh
        }
    };

    // Reconcile per-chunk hashes against the staged bytes: a truncated,
    // missing or corrupted partial file must never be treated as committed.
    let mut staged = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&staged_path)
        .map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("open staged file: {e}"))
        })?;
    let staged_len = staged
        .metadata()
        .map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("stat staged file: {e}"))
        })?
        .len();
    if staged_len != checkpoint.total_bytes {
        staged.set_len(checkpoint.total_bytes).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("resize staged file: {e}"))
        })?;
    }
    let mut verified = vec![false; checkpoint.chunk_count()];
    for index in 0..checkpoint.chunk_count() {
        let expected = checkpoint
            .chunk_hashes
            .get(index)
            .map(String::as_str)
            .unwrap_or("");
        if expected.is_empty() {
            continue;
        }
        let offset = checkpoint.chunk_offset(index);
        let len = checkpoint.chunk_len(index) as usize;
        staged.seek(SeekFrom::Start(offset)).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("seek staged file: {e}"))
        })?;
        let mut bytes = vec![0u8; len];
        staged.read_exact(&mut bytes).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("read staged chunk: {e}"))
        })?;
        if chunk_digest_matches(&checkpoint, index, &bytes)? {
            verified[index] = true;
        } else {
            checkpoint.chunk_hashes[index].clear();
        }
    }
    save_checkpoint(&checkpoint_path, &checkpoint)?;

    let resumed_chunks = verified.iter().filter(|&&v| v).count();
    let mut sequence = 0u64;
    emit(
        &config,
        &mut sequence,
        progress(
            0,
            TransferPhase::Resumed,
            checkpoint.bytes_verified(),
            checkpoint.total_bytes,
            checkpoint.committed(),
            checkpoint.chunk_hashes.clone(),
        ),
    );

    let mut downloaded_chunks = 0usize;
    for index in 0..checkpoint.chunk_count() {
        if verified[index] {
            continue;
        }
        if let Some(limit) = config.max_download_chunks {
            if downloaded_chunks >= limit {
                emit(
                    &config,
                    &mut sequence,
                    progress(
                        0,
                        TransferPhase::Interrupted,
                        checkpoint.bytes_verified(),
                        checkpoint.total_bytes,
                        checkpoint.committed(),
                        checkpoint.chunk_hashes.clone(),
                    ),
                );
                return Ok(None);
            }
        }
        let offset = checkpoint.chunk_offset(index);
        let len = checkpoint.chunk_len(index);
        let response = get_range(
            &config.addr,
            &config.request_path,
            offset,
            len,
            config.timeout,
        )
        .await?;
        if let Some(total) = response.total_bytes {
            if total != checkpoint.total_bytes {
                return Err(DistributionError::new(
                    FailureKind::ContentRange,
                    "Content-Range total size does not match the checkpoint",
                ));
            }
        }
        if response.body.len() as u64 != len {
            return Err(DistributionError::new(
                FailureKind::ChunkDigest,
                format!("chunk {index} length mismatch"),
            ));
        }
        let actual = super::types::sha256_hex(&response.body);
        // A recorded hash protects against a mid-flight server change; a new
        // chunk is sealed by its own hash before it is ever persisted to disk.
        if let Some(expected) = checkpoint.chunk_hashes.get(index) {
            if !expected.is_empty() && !super::types::digest_matches(expected, &actual)? {
                return Err(DistributionError::new(
                    FailureKind::ChunkDigest,
                    format!("chunk {index} digest mismatch on re-fetch"),
                ));
            }
        }
        staged.seek(SeekFrom::Start(offset)).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("seek staged file: {e}"))
        })?;
        staged.write_all(&response.body).map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("write chunk {index}: {e}"))
        })?;
        staged.sync_data().map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("sync chunk {index}: {e}"))
        })?;
        checkpoint.commit(index, &actual)?;
        save_checkpoint(&checkpoint_path, &checkpoint)?;
        downloaded_chunks += 1;
        emit(
            &config,
            &mut sequence,
            progress(
                0,
                TransferPhase::Downloading,
                checkpoint.bytes_verified(),
                checkpoint.total_bytes,
                checkpoint.committed(),
                checkpoint.chunk_hashes.clone(),
            ),
        );
    }
    let mut bytes = Vec::new();
    staged.seek(SeekFrom::Start(0)).map_err(|e| {
        DistributionError::new(
            FailureKind::Transport,
            format!("rewind staged archive: {e}"),
        )
    })?;
    staged.read_to_end(&mut bytes).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read staged archive: {e}"))
    })?;
    if bytes.len() as u64 != checkpoint.total_bytes {
        return Err(DistributionError::new(
            FailureKind::ArchiveDigest,
            "staged archive size mismatch; refusing publication",
        ));
    }
    let whole_digest = super::types::sha256_hex(&bytes);
    if !super::types::digest_matches(&config.expected_sha256, &whole_digest)? {
        return Err(DistributionError::new(
            FailureKind::ArchiveDigest,
            "full archive SHA256 mismatch; refusing publication",
        ));
    }
    let format = ArchiveFormat::from_path(Path::new(&config.file_name)).ok_or_else(|| {
        DistributionError::new(FailureKind::InvalidArchive, "unsupported archive file name")
    })?;
    let index = inspect_archive_bytes(&bytes, format)?;

    std::fs::create_dir_all(&config.publish_dir).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("create publish dir: {e}"))
    })?;
    let final_path = config.publish_dir.join(&config.file_name);
    if final_path.exists() {
        return Err(DistributionError::new(
            FailureKind::InvalidArchive,
            "publication target already exists; refusing overwrite",
        ));
    }
    std::fs::rename(&staged_path, &final_path).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("publish archive: {e}"))
    })?;
    let _ = std::fs::remove_file(&checkpoint_path);

    emit(
        &config,
        &mut sequence,
        progress(
            0,
            TransferPhase::Completed,
            bytes.len() as u64,
            bytes.len() as u64,
            checkpoint.chunk_count(),
            checkpoint.chunk_hashes.clone(),
        ),
    );
    Ok(Some(DeliveryReceipt {
        schema: RECEIPT_SCHEMA.to_string(),
        file_name: config.file_name.clone(),
        bytes: bytes.len() as u64,
        sha256: whole_digest,
        chunks_verified: checkpoint.chunk_count(),
        chunks_downloaded: downloaded_chunks,
        chunks_resumed: resumed_chunks,
        archive: index,
    }))
}

fn validate_single_file_name(name: &str) -> Result<(), DistributionError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || Path::new(name).is_absolute()
    {
        return Err(DistributionError::new(
            FailureKind::InvalidCheckpoint,
            format!("file name must be a single relative path component: {name}"),
        ));
    }
    Ok(())
}

fn emit(config: &RangeTransferConfig, sequence: &mut u64, mut event: TransferProgress) {
    *sequence += 1;
    event.sequence = *sequence;
    if let Some(callback) = &config.on_progress {
        callback(event);
    }
}

/// Convenience wrapper returning the workspace error type.
pub async fn range_transfer(
    config: &RangeTransferConfig,
) -> Result<Option<DeliveryReceipt>, ferrocp_types::Error> {
    run_range_transfer(config).await.map_err(into_error)
}
