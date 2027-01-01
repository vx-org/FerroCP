//! Minimal HTTP/1.1 byte-range client for local fixture servers.
//!
//! Uses only `tokio::net::TcpStream` (no TLS, no external endpoint);
//! `Content-Range` is explicitly parsed and validated against the requested
//! offset and byte count.

use super::types::{DistributionError, FailureKind, DEFAULT_HTTP_TIMEOUT};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// A single validated byte-range response.
pub(crate) struct RangeResponse {
    /// Total size reported by `Content-Range`, when present.
    pub total_bytes: Option<u64>,
    /// Exact body bytes for the requested range.
    pub body: Vec<u8>,
}

/// Encode a request path for HTTP/1.1 without percent-encoding `/` separators.
pub(crate) fn request_path(name: &str) -> String {
    let mut out = String::from("/");
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Resolve a request path to a file strictly inside `root` (no traversal).
pub(crate) fn resolve_fixture_path(root: &Path, request: &str) -> Option<PathBuf> {
    let raw = request.split('?').next()?.strip_prefix('/')?;
    let decoded = percent_decode(raw)?;
    if decoded.starts_with('/') || decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let mut out = root.to_path_buf();
    for part in decoded.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        out.push(part);
    }
    if !out.starts_with(root) || !out.is_file() {
        return None;
    }
    Some(out)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let hi = (hi as char).to_digit(16)? as u8;
            let lo = (lo as char).to_digit(16)? as u8;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Request exactly `offset..offset+len` from a local HTTP/1.1 server.
pub(crate) async fn get_range(
    addr: &str,
    path: &str,
    offset: u64,
    len: u64,
    timeout_duration: std::time::Duration,
) -> Result<RangeResponse, DistributionError> {
    let bounded = if timeout_duration.is_zero() {
        DEFAULT_HTTP_TIMEOUT
    } else {
        timeout_duration
    };
    timeout(bounded, get_range_inner(addr, path, offset, len))
        .await
        .map_err(|_| {
            DistributionError::new(FailureKind::Transport, "HTTP range request timed out")
        })?
}

async fn get_range_inner(
    addr: &str,
    path: &str,
    offset: u64,
    len: u64,
) -> Result<RangeResponse, DistributionError> {
    let mut stream = TcpStream::connect(addr).await.map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("connect {addr}: {e}"))
    })?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nRange: bytes={offset}-{end}\r\nConnection: close\r\n\r\n",
        end = offset + len - 1
    );
    stream.write_all(request.as_bytes()).await.map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("send request: {e}"))
    })?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("read response: {e}"))
    })?;
    let header_end = find_header_end(&raw).ok_or_else(|| {
        DistributionError::new(
            FailureKind::ContentRange,
            "HTTP response headers are incomplete",
        )
    })?;
    let headers = &raw[..header_end];
    let status = parse_status(headers)?;
    if status != 206 {
        return Err(DistributionError::new(
            FailureKind::ContentRange,
            format!("expected HTTP 206 Partial Content, got {status}"),
        ));
    }
    let content_range = header_value(headers, b"content-range")?;
    let (start, end, total) = parse_content_range(content_range)?;
    if start != offset || end - start + 1 != len {
        return Err(DistributionError::new(
            FailureKind::ContentRange,
            format!(
                "Content-Range {start}-{end}/{total:?} does not match requested bytes {offset}-{end_req}",
                end_req = offset + len - 1
            ),
        ));
    }
    if let Some(declared_total) = total {
        if end >= declared_total {
            return Err(DistributionError::new(
                FailureKind::ContentRange,
                "Content-Range end exceeds declared total size",
            ));
        }
    }
    let body = raw[header_end..].to_vec();
    if body.len() as u64 != len {
        return Err(DistributionError::new(
            FailureKind::ContentRange,
            format!(
                "body length {} does not match requested {}",
                body.len(),
                len
            ),
        ));
    }
    Ok(RangeResponse {
        total_bytes: total,
        body,
    })
}

/// Request the full file with no `Range` header to discover its size via `Content-Range: bytes 0-N/M`.
pub(crate) async fn probe_size(
    addr: &str,
    path: &str,
    timeout_duration: std::time::Duration,
) -> Result<u64, DistributionError> {
    let bounded = if timeout_duration.is_zero() {
        DEFAULT_HTTP_TIMEOUT
    } else {
        timeout_duration
    };
    timeout(bounded, probe_size_inner(addr, path))
        .await
        .map_err(|_| DistributionError::new(FailureKind::Transport, "HTTP probe timed out"))?
}

async fn probe_size_inner(addr: &str, path: &str) -> Result<u64, DistributionError> {
    let mut stream = TcpStream::connect(addr).await.map_err(|e| {
        DistributionError::new(FailureKind::Transport, format!("connect {addr}: {e}"))
    })?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nRange: bytes=0-0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| DistributionError::new(FailureKind::Transport, format!("send probe: {e}")))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| DistributionError::new(FailureKind::Transport, format!("read probe: {e}")))?;
    let header_end = find_header_end(&raw).ok_or_else(|| {
        DistributionError::new(
            FailureKind::ContentRange,
            "HTTP probe headers are incomplete",
        )
    })?;
    let headers = &raw[..header_end];
    let st = parse_status(headers)?;
    if st != 206 {
        return Err(DistributionError::new(
            FailureKind::ContentRange,
            "endpoint does not support HTTP byte ranges (expected 206)".to_string(),
        ));
    }
    let content_range = header_value(headers, b"content-range")?;
    let (_, _, total) = parse_content_range(content_range)?;
    total.ok_or_else(|| {
        DistributionError::new(
            FailureKind::ContentRange,
            "Content-Range is missing total size",
        )
    })
}

/// Strictly parse an HTTP/1.1 status line.
fn parse_status(headers: &[u8]) -> Result<u16, DistributionError> {
    let line_end = headers
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(headers.len());
    let line = std::str::from_utf8(&headers[..line_end]).map_err(|_| {
        DistributionError::new(
            FailureKind::ContentRange,
            "invalid HTTP status line encoding",
        )
    })?;
    let mut parts = line.splitn(3, ' ');
    match (parts.next(), parts.next()) {
        (Some("HTTP/1.1"), Some(status))
            if status.len() == 3 && status.bytes().all(|b| b.is_ascii_digit()) =>
        {
            status.parse::<u16>().map_err(|_| {
                DistributionError::new(FailureKind::ContentRange, "invalid HTTP status code")
            })
        }
        _ => Err(DistributionError::new(
            FailureKind::ContentRange,
            format!("invalid HTTP/1.1 status line: {line:?}"),
        )),
    }
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn header_value<'a>(headers: &'a [u8], name: &[u8]) -> Result<&'a str, DistributionError> {
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':');
        if let Some(colon) = colon {
            let key = line[..colon].to_ascii_lowercase();
            if key.as_slice() == name {
                let mut start = colon + 1;
                let mut end = line.len();
                while start < end && line[start].is_ascii_whitespace() {
                    start += 1;
                }
                while end > start && line[end - 1].is_ascii_whitespace() {
                    end -= 1;
                }
                return std::str::from_utf8(&line[start..end]).map_err(|e| {
                    DistributionError::new(
                        FailureKind::ContentRange,
                        format!("invalid header encoding: {e}"),
                    )
                });
            }
        }
    }
    Err(DistributionError::new(
        FailureKind::ContentRange,
        "missing required Content-Range header",
    ))
}

fn parse_content_range(text: &str) -> Result<(u64, u64, Option<u64>), DistributionError> {
    let rest = text.strip_prefix("bytes ").ok_or_else(|| {
        DistributionError::new(FailureKind::ContentRange, "Content-Range is not in bytes")
    })?;
    let (range, total) = rest.split_once('/').ok_or_else(|| {
        DistributionError::new(FailureKind::ContentRange, "Content-Range is missing '/'")
    })?;
    let (start, end) = range.split_once('-').ok_or_else(|| {
        DistributionError::new(FailureKind::ContentRange, "Content-Range is missing '-'")
    })?;
    let start = start.parse::<u64>().map_err(|_| {
        DistributionError::new(FailureKind::ContentRange, "invalid Content-Range start")
    })?;
    let end = end.parse::<u64>().map_err(|_| {
        DistributionError::new(FailureKind::ContentRange, "invalid Content-Range end")
    })?;
    if start > end {
        return Err(DistributionError::new(
            FailureKind::ContentRange,
            "Content-Range start exceeds end",
        ));
    }
    let total = if total == "*" {
        None
    } else {
        Some(total.parse::<u64>().map_err(|_| {
            DistributionError::new(FailureKind::ContentRange, "invalid Content-Range total")
        })?)
    };
    if let Some(total) = total {
        if total == 0 || end >= total {
            return Err(DistributionError::new(
                FailureKind::ContentRange,
                "Content-Range total is inconsistent",
            ));
        }
    }
    Ok((start, end, total))
}
