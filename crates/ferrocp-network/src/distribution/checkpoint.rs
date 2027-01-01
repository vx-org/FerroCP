//! Atomic, restart-safe byte-range checkpoints with per-chunk SHA256 hashes.

use super::types::{
    digest_matches, DistributionError, FailureKind, TransferPhase, TransferProgress,
    DEFAULT_CHUNK_BYTES,
};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Durable checkpoint describing all committed byte ranges of one archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeCheckpoint {
    /// Typed schema identifier.
    pub schema: String,
    /// Published file name bound to this checkpoint.
    pub file_name: String,
    /// Expected full-archive SHA256.
    pub expected_sha256: String,
    /// Total expected archive bytes.
    pub total_bytes: u64,
    /// Byte-range unit.
    pub chunk_bytes: u64,
    /// Lower-case hex SHA256 of each chunk, in file order.
    pub chunk_hashes: Vec<String>,
}

impl RangeCheckpoint {
    /// Create an empty checkpoint for `total_bytes`.
    pub fn new(
        file_name: impl Into<String>,
        expected_sha256: impl Into<String>,
        total_bytes: u64,
        chunk_bytes: u64,
    ) -> Result<Self, DistributionError> {
        let chunk_bytes = if chunk_bytes == 0 {
            DEFAULT_CHUNK_BYTES
        } else {
            chunk_bytes
        };
        if total_bytes == 0 {
            return Err(DistributionError::new(
                FailureKind::InvalidCheckpoint,
                "archive size must be non-zero",
            ));
        }
        let expected_sha256 = expected_sha256.into();
        digest_matches_check(&expected_sha256)?;
        Ok(Self {
            schema: super::types::RECEIPT_SCHEMA.to_string(),
            file_name: file_name.into(),
            expected_sha256,
            total_bytes,
            chunk_bytes,
            chunk_hashes: Vec::new(),
        })
    }

    /// Number of expected byte ranges.
    pub fn chunk_count(&self) -> usize {
        self.total_bytes.div_ceil(self.chunk_bytes) as usize
    }

    /// Byte offset of chunk `index`.
    pub fn chunk_offset(&self, index: usize) -> u64 {
        index as u64 * self.chunk_bytes
    }

    /// Exact byte length of chunk `index`.
    pub fn chunk_len(&self, index: usize) -> u64 {
        let start = self.chunk_offset(index);
        (self.total_bytes - start).min(self.chunk_bytes)
    }

    /// Indices of chunks not yet committed.
    pub fn missing_indices(&self) -> Vec<usize> {
        (0..self.chunk_count())
            .filter(|&i| i >= self.chunk_hashes.len() || self.chunk_hashes[i].is_empty())
            .collect()
    }

    /// Verify the checkpoint contract before reusing it.
    pub fn validate(&self) -> Result<(), DistributionError> {
        if self.schema != super::types::RECEIPT_SCHEMA {
            return Err(DistributionError::new(
                FailureKind::InvalidCheckpoint,
                "unknown checkpoint schema",
            ));
        }
        if self.total_bytes == 0 || self.chunk_bytes == 0 {
            return Err(DistributionError::new(
                FailureKind::InvalidCheckpoint,
                "checkpoint sizes must be non-zero",
            ));
        }
        digest_matches_check(&self.expected_sha256)?;
        if self.chunk_hashes.len() > self.chunk_count() {
            return Err(DistributionError::new(
                FailureKind::InvalidCheckpoint,
                "checkpoint has more chunks than the archive size allows",
            ));
        }
        // Empty slots represent uncommitted ranges (e.g. after clearing a
        // corrupt staged chunk or committing ranges out of order).
        for hash in &self.chunk_hashes {
            if !hash.is_empty() {
                super::types::parse_sha256(hash)?;
            }
        }
        Ok(())
    }

    /// Commit a verified chunk hash at `index`.
    pub fn commit(&mut self, index: usize, sha256: &str) -> Result<(), DistributionError> {
        super::types::parse_sha256(sha256)?;
        if index >= self.chunk_count() {
            return Err(DistributionError::new(
                FailureKind::InvalidCheckpoint,
                "chunk index out of range",
            ));
        }
        if self.chunk_hashes.len() <= index {
            self.chunk_hashes.resize(index + 1, String::new());
        }
        self.chunk_hashes[index] = sha256.to_ascii_lowercase();
        Ok(())
    }

    /// Number of committed chunks.
    pub fn committed(&self) -> usize {
        self.chunk_hashes.iter().filter(|h| !h.is_empty()).count()
    }

    /// Bytes covered by committed chunks.
    pub fn bytes_verified(&self) -> u64 {
        (0..self.chunk_count())
            .filter(|&i| {
                self.chunk_hashes
                    .get(i)
                    .map(|h| !h.is_empty())
                    .unwrap_or(false)
            })
            .map(|i| self.chunk_len(i))
            .sum()
    }

    /// Typed progress snapshot.
    pub fn progress(&self, sequence: u64, phase: TransferPhase) -> TransferProgress {
        super::types::progress(
            sequence,
            phase,
            self.bytes_verified(),
            self.total_bytes,
            self.committed(),
            self.chunk_hashes.clone(),
        )
    }
}

fn digest_matches_check(text: &str) -> Result<(), DistributionError> {
    super::types::parse_sha256(text).map(|_| ())
}

/// Persist a checkpoint atomically via a temp file + rename + parent fsync.
pub fn save_checkpoint(path: &Path, checkpoint: &RangeCheckpoint) -> Result<(), DistributionError> {
    checkpoint.validate()?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| {
        DistributionError::new(
            FailureKind::Transport,
            format!("create checkpoint dir: {e}"),
        )
    })?;
    let data = serde_json::to_vec_pretty(checkpoint).map_err(|e| {
        DistributionError::new(
            FailureKind::InvalidCheckpoint,
            format!("serialize checkpoint: {e}"),
        )
    })?;

    let tmp: PathBuf = path.with_extension("json.tmp");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| {
            DistributionError::new(FailureKind::Transport, format!("open temp checkpoint: {e}"))
        })?;
    file.write_all(&data).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("write checkpoint: {e}"))
    })?;
    file.sync_all().map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("sync checkpoint: {e}"))
    })?;
    drop(file);

    std::fs::rename(&tmp, path).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("publish checkpoint: {e}"))
    })?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Load and validate a persisted checkpoint.
pub fn load_checkpoint(path: &Path) -> Result<Option<RangeCheckpoint>, DistributionError> {
    if !path.exists() {
        return Ok(None);
    }
    let data = std::fs::read(path).map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read checkpoint: {e}"))
    })?;
    let checkpoint: RangeCheckpoint = serde_json::from_slice(&data).map_err(|e| {
        DistributionError::new(
            FailureKind::InvalidCheckpoint,
            format!("parse checkpoint: {e}"),
        )
    })?;
    checkpoint.validate()?;
    Ok(Some(checkpoint))
}

/// Verify a chunk's digest; returns `true` if a previously recorded hash matches.
pub fn chunk_digest_matches(
    checkpoint: &RangeCheckpoint,
    index: usize,
    bytes: &[u8],
) -> Result<bool, DistributionError> {
    let actual = super::types::sha256_hex(bytes);
    match checkpoint.chunk_hashes.get(index) {
        Some(expected) if !expected.is_empty() => digest_matches(expected, &actual),
        Some(_) | None => Ok(false),
    }
}
