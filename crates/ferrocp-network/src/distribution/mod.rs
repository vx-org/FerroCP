//! Narrow, reusable SDK slice for standard distribution archives and
//! bounded HTTP byte-range restart/resume.
//!
//! This module deliberately uses standard ZIP/ZIP64, `tar.zst` and `tar.gz`
//! containers, existing workspace codecs (`flate2`, `zstd`) and the existing
//! `ResumeManager` checkpoint convention. It adds no proprietary decoder,
//! downloader or archive format.

pub mod archive;
pub mod checkpoint;
pub(crate) mod http;
pub mod resume;
pub mod types;

#[cfg(test)]
mod tests;

pub use archive::{
    build_zip_sources, build_zip_volumes, extract_archive, inspect_archive, inspect_archive_bytes,
    publish_verified_file, verify_volumes,
};
pub use checkpoint::{chunk_digest_matches, load_checkpoint, save_checkpoint, RangeCheckpoint};
pub use resume::{range_transfer, run_range_transfer, RangeTransferConfig};
pub use types::{
    ArchiveEntry, ArchiveFormat, ArchiveIndex, BundleReceipt, BundleSource, DeliveryReceipt,
    DistributionError, FailureKind, TransferPhase, TransferProgress, VolumeDescriptor,
    DEFAULT_CHUNK_BYTES, RECEIPT_SCHEMA,
};
