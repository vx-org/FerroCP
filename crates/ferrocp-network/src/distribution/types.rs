//! Typed contracts for standard archive inspection, extraction and resumable HTTP delivery.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// Wire schema of the typed progress and receipt events.
pub const RECEIPT_SCHEMA: &str = "ferrocp.distribution.v1";

/// Default unit for byte-range resume over a single standard archive file.
pub const DEFAULT_CHUNK_BYTES: u64 = 512 * 1024;

/// Connect/read timeout applied to local fixture HTTP requests.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Supported standard archive containers (no proprietary format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    /// Standard ZIP, including ZIP64 records.
    Zip,
    /// PAX/GNU tar compressed with a raw zstd frame.
    TarZst,
    /// PAX/GNU tar compressed with gzip.
    TarGz,
}

impl ArchiveFormat {
    /// Detect the container from a file name.
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        if name.ends_with(".zip") {
            Some(Self::Zip)
        } else if name.ends_with(".tar.zst") {
            Some(Self::TarZst)
        } else if name.ends_with(".tar.gz") {
            Some(Self::TarGz)
        } else {
            None
        }
    }

    /// Canonical suffix used for published bundle files.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::TarZst => "tar.zst",
            Self::TarGz => "tar.gz",
        }
    }
}

/// One regular file inside a standard archive or volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntry {
    /// Archive-relative path using forward slashes.
    pub path: String,
    /// Logical uncompressed size in bytes.
    pub size: u64,
    /// Lower-case hex SHA256 of the uncompressed file contents.
    pub sha256: String,
}

/// Index of one standard archive or a complete per-volume archive set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveIndex {
    /// Typed schema identifier.
    pub schema: String,
    /// Detected standard container format.
    pub format: ArchiveFormat,
    /// Logical entry count before deduplication across volumes.
    pub entry_count: usize,
    /// Sum of logical uncompressed sizes.
    pub logical_bytes: u64,
    /// Sorted archive-relative entries.
    pub entries: Vec<ArchiveEntry>,
    /// True when ZIP64 end-of-central-directory records were present.
    pub zip64: bool,
    /// Complete volume descriptors when this is a per-volume archive set.
    pub volumes: Vec<VolumeDescriptor>,
}

/// One complete, independently readable standard ZIP volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeDescriptor {
    /// Volume file name.
    pub name: String,
    /// Volume size in bytes.
    pub bytes: u64,
    /// Lower-case hex SHA256 of the volume bytes.
    pub sha256: String,
    /// Archive-relative entries contained in this volume.
    pub entries: Vec<String>,
}

/// Explicit source files backing a distribution bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSource {
    /// Archive-relative path using forward slashes.
    pub relative_path: String,
    /// Absolute or relative path of the source file on disk.
    pub source_path: PathBuf,
}

/// A verified, publishable distribution bundle (never a partial result).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleReceipt {
    /// Typed schema identifier.
    pub schema: String,
    /// Standard container format.
    pub format: ArchiveFormat,
    /// Published file name.
    pub file_name: String,
    /// File size in bytes.
    pub bytes: u64,
    /// Lower-case hex SHA256 of the published file.
    pub sha256: String,
    /// Number of regular files represented in the bundle.
    pub file_count: usize,
    /// Sum of logical uncompressed file sizes.
    pub logical_bytes: u64,
    /// Per-file logical checksums.
    pub files: BTreeMap<String, String>,
    /// Complete volume descriptors when published as a volume set.
    pub volumes: Vec<VolumeDescriptor>,
}

/// Progress state emitted during a resumable HTTP delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    /// Typed schema identifier.
    pub schema: String,
    /// Monotonic event sequence starting at 1.
    pub sequence: u64,
    /// Current phase of the transfer.
    pub phase: TransferPhase,
    /// Bytes persisted by verified chunks so far.
    pub bytes_verified: u64,
    /// Total expected archive bytes, when known.
    pub total_bytes: u64,
    /// Number of byte ranges already committed.
    pub chunks_committed: usize,
    /// Completed chunk SHA256 values in order.
    pub chunk_hashes: Vec<String>,
}

/// Phase of a resumable HTTP delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    /// A checkpoint was loaded and verified; remaining ranges will be fetched.
    Resumed,
    /// A chunk is being fetched or verified.
    Downloading,
    /// All bytes and the full digest are verified; the receipt is published.
    Completed,
    /// The run stopped before completion; the checkpoint stays reusable.
    Interrupted,
}

/// Final receipt of a completed, digest-verified HTTP delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    /// Typed schema identifier.
    pub schema: String,
    /// Published file name.
    pub file_name: String,
    /// Final archive size in bytes.
    pub bytes: u64,
    /// Expected lower-case hex SHA256 of the complete archive.
    pub sha256: String,
    /// Number of byte ranges verified (including ranges restored from a checkpoint).
    pub chunks_verified: usize,
    /// Number of byte ranges fetched over HTTP during this run.
    pub chunks_downloaded: usize,
    /// Number of byte ranges restored from the checkpoint.
    pub chunks_resumed: usize,
    /// Structured standard-archive index of the published file.
    pub archive: ArchiveIndex,
}

/// Machine-readable failure classification for publication-refusing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// HTTP server rejected or omitted a required `Content-Range`.
    ContentRange,
    /// A chunk's SHA256 did not match the checkpoint.
    ChunkDigest,
    /// The reassembled archive's SHA256 did not match the expected digest.
    ArchiveDigest,
    /// A required bundle volume is missing.
    MissingVolume,
    /// A required bundle volume failed its digest check.
    CorruptVolume,
    /// The container could not be read as a standard archive.
    InvalidArchive,
    /// A checkpoint or request was inconsistent with the archive contract.
    InvalidCheckpoint,
    /// A network or local I/O failure interrupted the transfer.
    Transport,
}

/// Typed error carrying a failure kind so callers never inspect message text.
#[derive(Debug)]
pub struct DistributionError {
    /// Machine-readable classification.
    pub kind: FailureKind,
    /// Human-readable detail.
    pub message: String,
}

impl std::fmt::Display for DistributionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for DistributionError {}

impl DistributionError {
    /// Create a classified error.
    pub fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Stable lower-case label for receipt and log output.
    pub fn kind(&self) -> &'static str {
        self.kind.as_str()
    }
}

impl FailureKind {
    /// Stable lower-case label for receipt and log output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContentRange => "content_range",
            Self::ChunkDigest => "chunk_digest",
            Self::ArchiveDigest => "archive_digest",
            Self::MissingVolume => "missing_volume",
            Self::CorruptVolume => "corrupt_volume",
            Self::InvalidArchive => "invalid_archive",
            Self::InvalidCheckpoint => "invalid_checkpoint",
            Self::Transport => "transport",
        }
    }
}

/// Convert a typed distribution error into the workspace error type.
pub(crate) fn into_error(err: DistributionError) -> ferrocp_types::Error {
    ferrocp_types::Error::Network {
        message: err.to_string(),
    }
}

/// Lower-case hex SHA256 of arbitrary bytes.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

/// Lower-case hex encoding without an extra dependency in the SDK.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character lower-case hex SHA256 string.
pub(crate) fn parse_sha256(text: &str) -> Result<[u8; 32], DistributionError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(DistributionError::new(
            FailureKind::InvalidCheckpoint,
            "expected a 64-character lower-case hex SHA256",
        ));
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Compare expected and actual SHA256 strings in constant time.
pub(crate) fn digest_matches(expected: &str, actual: &str) -> Result<bool, DistributionError> {
    let expected_bytes = parse_sha256(expected)?;
    let actual_bytes = parse_sha256(actual)?;
    let mut diff = 0u8;
    for (a, b) in expected_bytes.iter().zip(actual_bytes.iter()) {
        diff |= a ^ b;
    }
    Ok(diff == 0)
}

/// Build a typed progress event.
pub(crate) fn progress(
    sequence: u64,
    phase: TransferPhase,
    bytes_verified: u64,
    total_bytes: u64,
    chunks_committed: usize,
    chunk_hashes: Vec<String>,
) -> TransferProgress {
    TransferProgress {
        schema: RECEIPT_SCHEMA.to_string(),
        sequence,
        phase,
        bytes_verified,
        total_bytes,
        chunks_committed,
        chunk_hashes,
    }
}
