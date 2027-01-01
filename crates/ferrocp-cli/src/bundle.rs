//! Thin CLI wrapper over the reusable `ferrocp-network::distribution` SDK slice.
//!
//! Every command emits typed `ferrocp.distribution.v1` JSON receipts and only
//! publishes verified standard archives (ZIP/ZIP64, tar.zst, tar.gz).

use anyhow::{bail, Result};
use ferrocp_network::distribution::{
    build_zip_sources, build_zip_volumes, extract_archive, inspect_archive, run_range_transfer,
    verify_volumes, BundleSource, RangeTransferConfig, TransferProgress, RECEIPT_SCHEMA,
};
use serde::Serialize;
use std::path::PathBuf;

/// Inspect a standard archive or complete per-volume ZIP set.
#[derive(Debug, clap::Args)]
pub struct InspectArgs {
    /// Standard .zip, .tar.zst, .tar.gz or first volume of a numbered ZIP set
    pub archive: PathBuf,
}

/// Extract a standard archive or complete per-volume ZIP set without overwriting.
#[derive(Debug, clap::Args)]
pub struct ExtractArgs {
    /// Standard .zip, .tar.zst, .tar.gz or first volume of a numbered ZIP set
    pub archive: PathBuf,
    /// Empty destination directory
    pub destination: PathBuf,
    /// Optional expected per-file SHA256 manifest JSON ({ "relative/path": "sha256" })
    #[arg(long)]
    pub expected_manifest: Option<PathBuf>,
}

/// Build a standard ZIP from explicit source files and publish it after digest verification.
#[derive(Debug, clap::Args)]
pub struct PackArgs {
    /// Source files as RELATIVE_PATH=FILE_PATH (repeatable)
    #[arg(long = "file", required = true)]
    pub files: Vec<String>,
    /// Staging directory for the unverified archive
    #[arg(long)]
    pub staging_dir: PathBuf,
    /// Final output directory receiving only the verified archive
    #[arg(long)]
    pub publish_dir: PathBuf,
    /// Output file name ending in .zip
    #[arg(long)]
    pub output_name: String,
    /// Also build complete standard per-volume ZIPs with at most N entries each
    #[arg(long)]
    pub max_entries_per_volume: Option<usize>,
}

/// Verify that all required volumes exist and match their SHA256 digests.
#[derive(Debug, clap::Args)]
pub struct VerifyVolumesArgs {
    /// Directory containing the volumes
    pub directory: PathBuf,
    /// Expected volumes as NAME=SHA256 (repeatable, in order)
    #[arg(long = "volume", required = true)]
    pub volumes: Vec<String>,
}

/// Fetch a standard archive over local HTTP byte ranges with restart/resume.
#[derive(Debug, clap::Args)]
pub struct FetchArgs {
    /// Local HTTP/1.1 host:port (loopback only)
    #[arg(long)]
    pub addr: String,
    /// HTTP request path, e.g. /archive.zip
    #[arg(long)]
    pub request_path: String,
    /// Published file name ending in .zip, .tar.zst or .tar.gz
    #[arg(long)]
    pub file_name: String,
    /// Expected full-archive lower-case hex SHA256
    #[arg(long)]
    pub expected_sha256: String,
    /// Directory for atomic checkpoints and staged bytes
    #[arg(long)]
    pub work_dir: PathBuf,
    /// Directory receiving the verified publication
    #[arg(long)]
    pub publish_dir: PathBuf,
    /// Byte-range unit (default 512 KiB)
    #[arg(long)]
    pub chunk_bytes: Option<u64>,
    /// Stop after N newly fetched chunks and keep the checkpoint for restart
    #[arg(long)]
    pub max_download_chunks: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct BundleEnvelope<T> {
    schema: &'static str,
    result: T,
}

#[derive(Debug, Clone, Serialize)]
struct ProgressEnvelope {
    schema: &'static str,
    phase: &'static str,
    bytes_verified: u64,
    total_bytes: u64,
    chunks_committed: usize,
    sequence: u64,
}

fn emit<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Dispatch `ferrocp bundle` commands.
pub async fn bundle_command(command: BundleCommand) -> Result<()> {
    match command {
        BundleCommand::Inspect(args) => {
            let index =
                inspect_archive(&args.archive).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            emit(&BundleEnvelope {
                schema: RECEIPT_SCHEMA,
                result: index,
            })
        }
        BundleCommand::Extract(args) => {
            let expected = match args.expected_manifest {
                Some(path) => {
                    let data = std::fs::read(&path)?;
                    Some(serde_json::from_slice::<
                        std::collections::BTreeMap<String, String>,
                    >(&data)?)
                }
                None => None,
            };
            let index = extract_archive(&args.archive, &args.destination, expected.as_ref())
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            emit(&BundleEnvelope {
                schema: RECEIPT_SCHEMA,
                result: index,
            })
        }
        BundleCommand::Pack(args) => {
            validate_single_file_name(&args.output_name)?;
            if !args.output_name.ends_with(".zip") {
                bail!("--output-name must end in .zip");
            }
            let sources = parse_sources(&args.files)?;
            match args.max_entries_per_volume {
                Some(max_entries) => {
                    let receipt = build_zip_volumes(
                        &sources,
                        &args.publish_dir,
                        volume_prefix(&args.output_name),
                        max_entries,
                    )
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    emit(&BundleEnvelope {
                        schema: RECEIPT_SCHEMA,
                        result: receipt,
                    })
                }
                None => {
                    let staging = args.staging_dir.join(&args.output_name);
                    let staged = build_zip_sources(&sources, &staging)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let final_path = args.publish_dir.join(&args.output_name);
                    let receipt = if staging != final_path {
                        ferrocp_network::distribution::publish_verified_file(
                            &staging,
                            &final_path,
                            &staged.sha256,
                        )
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                    } else {
                        staged
                    };
                    emit(&BundleEnvelope {
                        schema: RECEIPT_SCHEMA,
                        result: receipt,
                    })
                }
            }
        }
        BundleCommand::VerifyVolumes(args) => {
            let mut volumes = Vec::new();
            for spec in &args.volumes {
                let (name, sha256) = spec.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("invalid --volume '{spec}', expected NAME=SHA256")
                })?;
                validate_single_file_name(name)?;
                volumes.push(ferrocp_network::distribution::VolumeDescriptor {
                    name: name.to_string(),
                    bytes: 0,
                    sha256: sha256.to_string(),
                    entries: Vec::new(),
                });
            }
            verify_volumes(&args.directory, &volumes)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            emit(&BundleEnvelope {
                schema: RECEIPT_SCHEMA,
                result: serde_json::json!({ "verified": volumes.len() }),
            })
        }
        BundleCommand::Fetch(args) => {
            ensure_loopback(&args.addr)?;
            validate_single_file_name(&args.file_name)?;
            let mut config = RangeTransferConfig::new(
                args.addr,
                args.request_path,
                args.file_name,
                args.expected_sha256,
                args.work_dir,
                args.publish_dir,
            );
            if let Some(chunk_bytes) = args.chunk_bytes {
                config.chunk_bytes = chunk_bytes;
            }
            config.max_download_chunks = args.max_download_chunks;
            let handle = std::sync::Arc::new(std::sync::Mutex::new(Vec::<ProgressEnvelope>::new()));
            let recorder = std::sync::Arc::clone(&handle);
            config.on_progress = Some(Box::new(move |event: TransferProgress| {
                recorder.lock().unwrap().push(ProgressEnvelope {
                    schema: RECEIPT_SCHEMA,
                    phase: match event.phase {
                        ferrocp_network::distribution::TransferPhase::Resumed => "resumed",
                        ferrocp_network::distribution::TransferPhase::Downloading => "downloading",
                        ferrocp_network::distribution::TransferPhase::Completed => "completed",
                        ferrocp_network::distribution::TransferPhase::Interrupted => "interrupted",
                    },
                    bytes_verified: event.bytes_verified,
                    total_bytes: event.total_bytes,
                    chunks_committed: event.chunks_committed,
                    sequence: event.sequence,
                });
            }));
            let receipt = run_range_transfer(&config)
                .await
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let progress = handle.lock().unwrap().clone();
            emit(&BundleEnvelope {
                schema: RECEIPT_SCHEMA,
                result: serde_json::json!({ "receipt": receipt, "progress": progress }),
            })
        }
    }
}

/// CLI subcommands for the distribution SDK slice.
#[derive(Debug, clap::Subcommand)]
pub enum BundleCommand {
    /// Inspect a standard archive or complete per-volume ZIP set
    Inspect(InspectArgs),
    /// Extract a standard archive or complete per-volume ZIP set safely
    Extract(ExtractArgs),
    /// Build and publish a verified standard ZIP or complete volume set
    Pack(PackArgs),
    /// Verify all required volumes by SHA256 before extraction
    VerifyVolumes(VerifyVolumesArgs),
    /// Fetch a standard archive over local HTTP byte ranges with resume
    Fetch(FetchArgs),
}

fn parse_sources(specs: &[String]) -> Result<Vec<BundleSource>> {
    let mut sources = Vec::with_capacity(specs.len());
    for spec in specs {
        let (relative_path, source_path) = spec.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("invalid --file '{spec}', expected RELATIVE_PATH=FILE_PATH")
        })?;
        if relative_path.is_empty() || source_path.is_empty() {
            bail!("invalid --file '{spec}', both paths must be non-empty");
        }
        sources.push(BundleSource {
            relative_path: relative_path.to_string(),
            source_path: PathBuf::from(source_path),
        });
    }
    Ok(sources)
}

fn volume_prefix(output_name: &str) -> &str {
    output_name.strip_suffix(".zip").unwrap_or(output_name)
}

fn validate_single_file_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || std::path::Path::new(name).is_absolute()
    {
        bail!("file name must be a single relative path component, got '{name}'");
    }
    Ok(())
}

fn ensure_loopback(addr: &str) -> Result<()> {
    // Prefer structured SocketAddr parsing so IPv6 loopback ([::1]:8080)
    // resolves correctly; fall back to localhost:port only.
    if let Ok(socket) = addr.parse::<std::net::SocketAddr>() {
        if socket.ip().is_loopback() {
            return Ok(());
        }
        bail!(
            "--addr must target a loopback HTTP fixture, got '{}'",
            socket.ip()
        );
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("--addr must be host:port, got '{addr}'"))?;
    if host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok() {
        return Ok(());
    }
    bail!("--addr must target a loopback HTTP fixture, got '{host}'");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sources_validates_contract() {
        let sources = parse_sources(&["a/b.txt=/tmp/a.txt".to_string()]).unwrap();
        assert_eq!(sources[0].relative_path, "a/b.txt");
        assert_eq!(sources[0].source_path, PathBuf::from("/tmp/a.txt"));
        assert!(parse_sources(&["missing-equals".to_string()]).is_err());
        assert!(parse_sources(&["=/tmp/a.txt".to_string()]).is_err());
    }

    #[test]
    fn loopback_guard_rejects_remote_endpoints() {
        assert!(ensure_loopback("127.0.0.1:8080").is_ok());
        assert!(ensure_loopback("[::1]:8080").is_ok());
        assert!(ensure_loopback("localhost:8080").is_ok());
        assert!(ensure_loopback("example.com:80").is_err());
        assert!(ensure_loopback("[::ffff:127.0.0.1]:8080").is_err());
        assert!(ensure_loopback("127.0.0.1").is_err());
    }

    #[test]
    fn single_file_name_guard_rejects_traversal() {
        assert!(validate_single_file_name("bundle.zip").is_ok());
        assert!(validate_single_file_name("../escape.zip").is_err());
        assert!(validate_single_file_name("a/b.zip").is_err());
        assert!(validate_single_file_name("..\\escape.zip").is_err());
    }

    #[test]
    fn volume_prefix_strips_zip() {
        assert_eq!(volume_prefix("part.zip"), "part");
        assert_eq!(volume_prefix("bundle.tar.gz"), "bundle.tar.gz");
    }
}
