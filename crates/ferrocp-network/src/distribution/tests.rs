//! Three-path regression tests for the narrow distribution SDK slice:
//! valid contracts, invalid/boundary inputs and classified failure handling.

use super::archive::{
    build_zip_sources, build_zip_volumes, extract_archive, inspect_archive, inspect_archive_bytes,
    publish_verified_file, verify_volumes,
};
use super::checkpoint::{load_checkpoint, save_checkpoint, RangeCheckpoint};
use super::http::{request_path, resolve_fixture_path};
use super::resume::{run_range_transfer, RangeTransferConfig};
use super::types::{
    ArchiveFormat, BundleSource, DistributionError, FailureKind, TransferPhase, TransferProgress,
    DEFAULT_CHUNK_BYTES, RECEIPT_SCHEMA,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Optional external interoperability fixture directory supplied by the test harness.
const FIXTURE_DIR_ENV: &str = "FERROCP_DISTRIBUTION_FIXTURE_DIR";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fixture_path(name: &str) -> Option<PathBuf> {
    let root = match std::env::var_os(FIXTURE_DIR_ENV) {
        Some(value) => PathBuf::from(value),
        None => return None,
    };
    if root.is_dir() {
        Some(root.join(name))
    } else {
        None
    }
}

fn test_sources(root: &Path) -> Vec<BundleSource> {
    let mut sources = Vec::new();
    let files = [
        ("small/file_00.bin", vec![0x11u8; 4096]),
        ("small/file_01.bin", vec![0x22u8; 4096]),
        (
            "本地化/资源 包/说明_UTF8.txt",
            "FerroCP 157 UTF-8\n".as_bytes().to_vec(),
        ),
        (
            "packages/demo_pkg/1.0.0/package.py",
            b"name = 'demo_pkg'\n".to_vec(),
        ),
    ];
    for (relative, data) in files {
        let path = root.join("corpus").join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &data).unwrap();
        sources.push(BundleSource {
            relative_path: relative.to_string(),
            source_path: path,
        });
    }
    sources
}

fn expected_map(sources: &[BundleSource]) -> BTreeMap<String, String> {
    sources
        .iter()
        .map(|s| {
            (
                s.relative_path.clone(),
                sha256_hex(&std::fs::read(&s.source_path).unwrap()),
            )
        })
        .collect()
}

struct ShutdownHandle(Option<oneshot::Sender<()>>);

#[derive(Clone)]
struct FixtureServer {
    addr: String,
    serve_dir: PathBuf,
    serve_name: String,
    bad_range: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl FixtureServer {
    async fn start(serve_dir: PathBuf, serve_name: String) -> (Self, ShutdownHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let addr = listener.local_addr().unwrap().to_string();
        let bad_range = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let server = Self {
            addr: addr.clone(),
            serve_dir,
            serve_name,
            bad_range: Arc::clone(&bad_range),
            stopped: Arc::clone(&stopped),
        };
        let state = server.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break };
                        let state = state.clone();
                        tokio::spawn(async move {
                            handle_connection(&mut stream, &state).await;
                        });
                    }
                }
            }
        });
        (server, ShutdownHandle(Some(shutdown_tx)))
    }
}

impl ShutdownHandle {
    fn stop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for ShutdownHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_connection(stream: &mut tokio::net::TcpStream, state: &FixtureServer) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let request = text.split("\r\n").next().unwrap_or("");
    let range_header = text
        .split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
        .unwrap_or("");
    let path = request.split_whitespace().nth(1).unwrap_or("/");
    if path != request_path(&state.serve_name)
        || !range_header
            .to_ascii_lowercase()
            .starts_with("range: bytes=")
    {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    }
    let Some(contents) = resolve_fixture_path(&state.serve_dir, path) else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let data = std::fs::read(contents).unwrap();
    let range = range_header
        .split_once('=')
        .map(|(_, r)| r.trim())
        .unwrap_or("0-0");
    let (start, end) = range.split_once('-').unwrap_or(("0", "0"));
    let start: u64 = start.parse().unwrap_or(0);
    let mut end: u64 = end.parse().unwrap_or(0).min(data.len() as u64 - 1);
    if state.bad_range.load(Ordering::Relaxed) && end > start {
        end -= 1;
    }
    if end < start || end >= data.len() as u64 {
        let _ = stream
            .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }
    let slice = &data[start as usize..=end as usize];
    let header = format!(
        "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        data.len(),
        slice.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(slice).await;
}

fn config_for(
    server: &FixtureServer,
    work: &Path,
    publish: &Path,
    name: &str,
    digest: &str,
) -> RangeTransferConfig {
    let mut config = RangeTransferConfig::new(
        server.addr.clone(),
        format!("/{}", name),
        name,
        digest,
        work.join("state"),
        publish,
    );
    config.timeout = Duration::from_secs(5);
    config
}

#[tokio::test]
async fn fixture_zip64_and_tar_zst_independent_contract() {
    let Some(root) = fixture_path("") else {
        return;
    };
    let zip64 = root.join("archive_zip64_explicit.zip");
    let tar_zst = root.join("archive.tar.zst");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("sidecar.index.json")).unwrap()).unwrap();
    let expected: BTreeMap<String, String> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["path"].as_str().unwrap().to_string(),
                e["sha256"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(expected.len(), 32);

    for (file, format) in [
        ("archive_zip64_explicit.zip", ArchiveFormat::Zip),
        ("archive.tar.zst", ArchiveFormat::TarZst),
    ] {
        let path = if format == ArchiveFormat::Zip {
            &zip64
        } else {
            &tar_zst
        };
        let index = inspect_archive(path).unwrap();
        assert_eq!(index.format, format);
        assert_eq!(index.entry_count, 32);
        assert_eq!(index.entries.len(), 32);
        assert_eq!(index.logical_bytes, 5_917_353);
        let observed: BTreeMap<String, String> = index
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.sha256.clone()))
            .collect();
        assert_eq!(observed, expected, "entry hashes for {file}");
        if format == ArchiveFormat::Zip {
            assert!(index.zip64, "explicit ZIP64 EOCD must be detected");
        }
        let dest = tempfile::tempdir().unwrap();
        let extracted = extract_archive(path, dest.path(), Some(&expected)).unwrap();
        assert_eq!(extracted.entries.len(), 32);
        for (relative, hash) in &expected {
            assert_eq!(
                sha256_hex(&std::fs::read(dest.path().join(relative)).unwrap()),
                *hash
            );
        }
    }

    // Complete per-volume standard ZIPs: all 32 entries across 3 volumes.
    let volumes_root = tempfile::tempdir().unwrap();
    for name in ["volume_01.zip", "volume_02.zip", "volume_03.zip"] {
        std::fs::copy(root.join(name), volumes_root.path().join(name)).unwrap();
    }
    let volume_index = inspect_archive(&volumes_root.path().join("volume_01.zip")).unwrap();
    assert_eq!(volume_index.volumes.len(), 3);
    assert_eq!(volume_index.entries.len(), 32);
    let extracted_dir = tempfile::tempdir().unwrap();
    let extracted = extract_archive(
        &volumes_root.path().join("volume_01.zip"),
        extracted_dir.path(),
        Some(&expected),
    )
    .unwrap();
    assert_eq!(extracted.entries.len(), 32);

    // Missing volume refuses publication and names the missing membership.
    std::fs::remove_file(volumes_root.path().join("volume_02.zip")).unwrap();
    let err = extract_archive(
        &volumes_root.path().join("volume_01.zip"),
        &tempfile::tempdir().unwrap().path().join("missing"),
        Some(&expected),
    )
    .unwrap_err();
    assert_eq!(err.kind(), "missing_volume");
}

#[tokio::test]
async fn standard_build_extract_and_corrupt_refusal() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let expected = expected_map(&sources);

    let staged = temp.path().join("staging").join("bundle.zip");
    let receipt = build_zip_sources(&sources, &staged).unwrap();
    assert_eq!(receipt.schema, RECEIPT_SCHEMA);
    assert_eq!(receipt.file_count, 4);
    assert_eq!(receipt.files, expected);
    let published = publish_verified_file(
        &staged,
        &temp.path().join("out").join("bundle.zip"),
        &receipt.sha256,
    )
    .unwrap();
    assert_eq!(published.sha256, receipt.sha256);

    let dest = tempfile::tempdir().unwrap();
    extract_archive(
        &temp.path().join("out").join("bundle.zip"),
        dest.path(),
        Some(&expected),
    )
    .unwrap();
    for (relative, hash) in &expected {
        assert_eq!(
            sha256_hex(&std::fs::read(dest.path().join(relative)).unwrap()),
            *hash
        );
    }

    // Corrupt archive refuses publication at the full-digest gate.
    let corrupt = temp.path().join("corrupt.zip");
    std::fs::write(&corrupt, b"PK\x05\x06").unwrap();
    let err = publish_verified_file(&corrupt, &temp.path().join("out2.zip"), &receipt.sha256)
        .err()
        .unwrap();
    assert_eq!(err.kind(), "archive_digest");
    assert!(!temp.path().join("out2.zip").exists());

    // Complete standard volume set, then missing and corrupt volume rejection.
    let volume_dir = temp.path().join("volumes");
    let volume_receipt = build_zip_volumes(&sources, &volume_dir, "part_", 2).unwrap();
    assert_eq!(volume_receipt.volumes.len(), 2);
    verify_volumes(&volume_dir, &volume_receipt.volumes).unwrap();
    let vol_dest = tempfile::tempdir().unwrap();
    let vol_index =
        extract_archive(&volume_dir.join("part_01.zip"), vol_dest.path(), None).unwrap();
    assert_eq!(vol_index.entries.len(), 4);

    let missing = vec![
        volume_receipt.volumes[0].clone(),
        super::VolumeDescriptor {
            name: "part_99.zip".to_string(),
            bytes: 1,
            sha256: "0".repeat(64),
            entries: Vec::new(),
        },
    ];
    assert_eq!(
        verify_volumes(&volume_dir, &missing).unwrap_err().kind(),
        "missing_volume"
    );

    let mut corrupted = volume_receipt.volumes.clone();
    corrupted[0].sha256 = "a".repeat(64);
    assert_eq!(
        verify_volumes(&volume_dir, &corrupted).unwrap_err().kind(),
        "corrupt_volume"
    );

    // Invalid / boundary inputs fail closed.
    assert!(build_zip_sources(&[], &temp.path().join("empty.zip")).is_err());
    assert!(inspect_archive_bytes(
        &std::fs::read(temp.path().join("out/bundle.zip")).unwrap(),
        ArchiveFormat::TarZst
    )
    .is_err());
}

#[tokio::test]
async fn range_checkpoint_restart_and_corrupt_chunk_refusal() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let staged = temp.path().join("bundle.zip");
    let receipt = build_zip_sources(&sources, &staged).unwrap();
    let bytes = std::fs::read(&staged).unwrap();
    let mut checkpoint = RangeCheckpoint::new(
        "bundle.zip",
        receipt.sha256.clone(),
        bytes.len() as u64,
        4096,
    )
    .unwrap();
    assert_eq!(checkpoint.chunk_count(), bytes.len().div_ceil(4096));
    assert_eq!(checkpoint.committed(), 0);
    assert_eq!(checkpoint.missing_indices().len(), checkpoint.chunk_count());

    for (index, chunk) in bytes.chunks(4096).enumerate() {
        checkpoint.commit(index, &sha256_hex(chunk)).unwrap();
    }
    assert_eq!(checkpoint.committed(), checkpoint.chunk_count());
    assert_eq!(checkpoint.bytes_verified(), bytes.len() as u64);
    let cp_path = temp.path().join("bundle.checkpoint.json");
    save_checkpoint(&cp_path, &checkpoint).unwrap();
    let reloaded = load_checkpoint(&cp_path).unwrap().unwrap();
    assert_eq!(reloaded, checkpoint);
    let first_chunk_len = std::cmp::min(4096, bytes.len());
    assert!(
        super::checkpoint::chunk_digest_matches(&reloaded, 0, &bytes[..first_chunk_len]).unwrap()
    );

    // A flipped chunk fails digest verification.
    let mut bad = bytes[..first_chunk_len].to_vec();
    bad[0] ^= 0xff;
    assert!(!super::checkpoint::chunk_digest_matches(&reloaded, 0, &bad).unwrap());
    assert!(checkpoint.commit(9999, &sha256_hex(&bad)).is_err());

    // Empty slots from out-of-order commit or cleared corrupt chunks are valid.
    let mut sparse = RangeCheckpoint::new(
        "bundle.zip",
        receipt.sha256.clone(),
        bytes.len() as u64,
        256,
    )
    .unwrap();
    sparse.commit(2, &sha256_hex(&bytes[512..768])).unwrap();
    assert_eq!(sparse.chunk_hashes.len(), 3);
    assert_eq!(sparse.committed(), 1);
    sparse.chunk_hashes[0].clear();
    save_checkpoint(&cp_path, &sparse).unwrap();
    assert_eq!(load_checkpoint(&cp_path).unwrap().unwrap(), sparse);

    // Zero size and malformed digest are refused.
    assert!(RangeCheckpoint::new("x.zip", "0".repeat(64), 0, 4096).is_err());
    assert!(RangeCheckpoint::new("x.zip", "not-a-digest", 100, 4096).is_err());
    sparse.chunk_hashes[1] = "not-a-digest".to_string();
    assert!(save_checkpoint(&cp_path, &sparse).is_err());
    std::fs::write(&cp_path, b"{invalid").unwrap();
    assert!(load_checkpoint(&cp_path).is_err());
}

#[tokio::test]
async fn local_http_range_disconnect_reopen_and_digest() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let staged = temp.path().join("bundle.zip");
    let receipt = build_zip_sources(&sources, &staged).unwrap();
    let bytes = std::fs::read(&staged).unwrap();
    let (server, mut _server_handle) = FixtureServer::start(
        staged.parent().unwrap().to_path_buf(),
        "bundle.zip".to_string(),
    )
    .await;

    let mut config = config_for(
        &server,
        temp.path(),
        &temp.path().join("published"),
        "bundle.zip",
        &receipt.sha256,
    );
    config.chunk_bytes = 128;
    config.max_download_chunks = Some(1);
    let events = Arc::new(std::sync::Mutex::new(Vec::<TransferProgress>::new()));
    let recorder = Arc::clone(&events);
    config.on_progress = Some(Box::new(move |event| recorder.lock().unwrap().push(event)));

    // First attempt: bounded interrupt after one verified chunk, no publication.
    assert!(run_range_transfer(&config).await.unwrap().is_none());
    assert!(!temp.path().join("published/bundle.zip").exists());
    {
        let captured = events.lock().unwrap();
        assert!(captured.iter().any(|e| e.phase == TransferPhase::Resumed));
        assert!(captured
            .iter()
            .any(|e| e.phase == TransferPhase::Interrupted));
        assert!(captured.iter().all(|e| e.schema == RECEIPT_SCHEMA));
        assert!(captured
            .iter()
            .all(|e| e.bytes_verified <= bytes.len() as u64));
    }

    // Restart: clear the attempt bound, resume remaining ranges, validate
    // Content-Range and full digest.
    config.max_download_chunks = None;
    let second = run_range_transfer(&config)
        .await
        .unwrap()
        .expect("restart must complete publication");
    assert_eq!(second.schema, RECEIPT_SCHEMA);
    assert_eq!(second.sha256, receipt.sha256);
    assert_eq!(second.bytes, bytes.len() as u64);
    assert_eq!(second.chunks_resumed, 1);
    assert_eq!(
        second.chunks_downloaded + second.chunks_resumed,
        second.chunks_verified
    );
    assert_eq!(second.archive.entries.len(), 4);
    assert_eq!(
        std::fs::read(temp.path().join("published/bundle.zip")).unwrap(),
        bytes
    );
    let dest = tempfile::tempdir().unwrap();
    extract_archive(
        &temp.path().join("published/bundle.zip"),
        dest.path(),
        Some(&expected_map(&sources)),
    )
    .unwrap();
    _server_handle.stop();
}

#[tokio::test]
async fn local_http_rejects_bad_content_range_and_wrong_digest() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let staged = temp.path().join("bundle.zip");
    let receipt = build_zip_sources(&sources, &staged).unwrap();
    let (server, mut _server_handle) = FixtureServer::start(
        staged.parent().unwrap().to_path_buf(),
        "bundle.zip".to_string(),
    )
    .await;

    // Wrong expected digest refuses publication even after fetching all chunks.
    let wrong = config_for(
        &server,
        &temp.path().join("wrong"),
        &temp.path().join("published_wrong"),
        "bundle.zip",
        &"0".repeat(64),
    );
    let err = run_range_transfer(&wrong).await.err().unwrap();
    assert_eq!(err.kind(), "archive_digest");
    assert!(!temp.path().join("published_wrong/bundle.zip").exists());

    // Invalid Content-Range refuses publication and records no verified ranges.
    server.bad_range.store(true, Ordering::Relaxed);
    let bad = config_for(
        &server,
        &temp.path().join("bad"),
        &temp.path().join("published_bad"),
        "bundle.zip",
        &receipt.sha256,
    );
    let err = run_range_transfer(&bad).await.err().unwrap();
    assert_eq!(err.kind(), "content_range");
    assert!(!temp.path().join("published_bad/bundle.zip").exists());
    _server_handle.stop();
}

#[test]
fn request_path_and_fixture_resolution_refuse_traversal() {
    assert_eq!(
        request_path("archive_zip64_explicit.zip"),
        "/archive_zip64_explicit.zip"
    );
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("ok.zip"), b"data").unwrap();
    assert_eq!(
        resolve_fixture_path(root.path(), "/ok.zip"),
        Some(root.path().join("ok.zip"))
    );
    assert!(resolve_fixture_path(root.path(), "/../secret").is_none());
    assert!(resolve_fixture_path(root.path(), "/%2e%2e/secret").is_none());
    assert!(resolve_fixture_path(root.path(), "/missing.zip").is_none());
    assert_eq!(DEFAULT_CHUNK_BYTES, 512 * 1024);
}

#[tokio::test]
async fn local_http_recovers_from_corrupted_staged_chunk() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let staged = temp.path().join("bundle.zip");
    let receipt = build_zip_sources(&sources, &staged).unwrap();
    let bytes = std::fs::read(&staged).unwrap();
    let (server, mut server_handle) = FixtureServer::start(
        staged.parent().unwrap().to_path_buf(),
        "bundle.zip".to_string(),
    )
    .await;

    let mut config = config_for(
        &server,
        temp.path(),
        &temp.path().join("published"),
        "bundle.zip",
        &receipt.sha256,
    );
    config.chunk_bytes = 128;
    config.max_download_chunks = Some(1);
    assert!(run_range_transfer(&config).await.unwrap().is_none());

    // Tamper with a verified staged chunk; the next restart must clear its
    // checkpoint slot and re-fetch it instead of failing validation.
    let work_dir = config.work_dir.clone();
    let partial = work_dir.join("bundle.zip.partial");
    let mut corrupted = std::fs::read(&partial).unwrap();
    corrupted[0] ^= 0xff;
    std::fs::write(&partial, &corrupted).unwrap();

    config.max_download_chunks = None;
    let recovered = run_range_transfer(&config)
        .await
        .unwrap()
        .expect("corrupt staged chunk must be re-fetched and published");
    assert_eq!(recovered.sha256, receipt.sha256);
    assert_eq!(recovered.chunks_resumed, 0);
    assert_eq!(recovered.chunks_downloaded, recovered.chunks_verified);
    assert_eq!(
        std::fs::read(temp.path().join("published/bundle.zip")).unwrap(),
        bytes
    );
    server_handle.stop();
}

#[test]
fn extract_archive_staging_leaves_no_partial_files_and_reports_format() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let expected = expected_map(&sources);

    // Build a standard .tar.gz from a PAX tar using the workspace flate2 crate.
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for source in &sources {
            let mut header = tar::Header::new_gnu();
            let data = std::fs::read(&source.source_path).unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, &source.relative_path, &data[..])
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &tar_bytes).unwrap();
    let tar_gz = temp.path().join("bundle.tar.gz");
    std::fs::write(&tar_gz, encoder.finish().unwrap()).unwrap();

    let valid_dest = temp.path().join("valid");
    let index = extract_archive(&tar_gz, &valid_dest, Some(&expected)).unwrap();
    assert_eq!(index.format, ArchiveFormat::TarGz);
    assert_eq!(index.entries.len(), sources.len());
    for (relative, hash) in &expected {
        assert_eq!(
            sha256_hex(&std::fs::read(valid_dest.join(relative)).unwrap()),
            *hash
        );
    }

    // A missing entry from the expected manifest must leave the destination
    // completely absent, with no staging directory left behind.
    let mut short_manifest = expected.clone();
    short_manifest.insert("absent.txt".to_string(), "0".repeat(64));
    let failed_dest = temp.path().join("failed");
    let err = extract_archive(&tar_gz, &failed_dest, Some(&short_manifest)).unwrap_err();
    assert_eq!(err.kind(), "missing_volume");
    assert!(!failed_dest.exists());
    assert_eq!(
        std::fs::read_dir(temp.path())
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ferrocp-extract-"))
            .count(),
        0
    );

    // A corrupt volume set likewise refuses publication with zero partial files.
    let volume_dir = temp.path().join("volumes");
    let volume_receipt = build_zip_volumes(&sources, &volume_dir, "bundle_", 2).unwrap();
    std::fs::remove_file(volume_dir.join("bundle_02.zip")).unwrap();
    let vol_dest = temp.path().join("failed_volumes");
    let err = extract_archive(
        &volume_dir.join("bundle_01.zip"),
        &vol_dest,
        Some(&expected),
    )
    .unwrap_err();
    assert_eq!(err.kind(), "missing_volume");
    assert!(!vol_dest.exists());
    assert_eq!(
        std::fs::read_dir(temp.path())
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ferrocp-extract-"))
            .count(),
        0
    );
    assert_eq!(volume_receipt.volumes.len(), 2);
}

#[test]
fn digit_suffixed_single_zip_and_volume_names() {
    let temp = tempfile::tempdir().unwrap();
    let sources = test_sources(temp.path());
    let staged = temp.path().join("archive_zip64.zip");
    let receipt = build_zip_sources(&sources, &staged).unwrap();
    let index = inspect_archive(&staged).unwrap();
    assert!(index.volumes.is_empty());
    assert_eq!(index.format, ArchiveFormat::Zip);
    assert_eq!(index.entries.len(), 4);
    let dest = temp.path().join("digit_out");
    let extracted = extract_archive(&staged, &dest, Some(&expected_map(&sources))).unwrap();
    assert_eq!(extracted.entries.len(), 4);

    // Volume names with separators must preserve their prefix verbatim.
    let volume_dir = temp.path().join("part_volumes");
    let volume_receipt = build_zip_volumes(&sources, &volume_dir, "part-", 2).unwrap();
    assert_eq!(volume_receipt.volumes[0].name, "part-01.zip");
    assert_eq!(volume_receipt.volumes[1].name, "part-02.zip");
    let vol_index = inspect_archive(&volume_dir.join("part-01.zip")).unwrap();
    assert_eq!(vol_index.volumes.len(), 2);
    assert_eq!(vol_index.entries.len(), 4);

    // Reject traversal in volume descriptors before touching the filesystem.
    let err = verify_volumes(
        temp.path(),
        &[super::VolumeDescriptor {
            name: "../escape.zip".to_string(),
            bytes: 1,
            sha256: "0".repeat(64),
            entries: Vec::new(),
        }],
    )
    .unwrap_err();
    assert_eq!(err.kind(), "invalid_archive");
    assert_eq!(
        std::fs::read(&staged).unwrap().len(),
        receipt.bytes as usize
    );
}

#[test]
fn typed_errors_are_classified_not_message_parsed() {
    let err = DistributionError::new(FailureKind::CorruptVolume, "bad volume");
    assert_eq!(err.kind(), "corrupt_volume");
    assert!(std::error::Error::source(&err).is_none());
    assert_eq!(super::types::hex_lower(&[0xab, 0xcd]), "abcd");
    assert!(super::types::parse_sha256("ABCD").is_err());
}
