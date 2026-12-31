//! Minimal HTTP/1.1 request reading for fnox's loopback listeners: the
//! credential proxy and the `request_secret` page.
//!
//! Errors are plain messages; each caller wraps them in its own error.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};

/// Largest request line plus headers that is read
pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Why a request could not be read
#[derive(Debug)]
pub(crate) enum HttpReadError {
    /// The body is larger than the caller allows (413)
    BodyTooLarge { limit: u64 },
    /// The request line and headers are larger than [`MAX_HEADER_BYTES`] (431)
    HeadersTooLarge,
    /// Anything else the client sent wrong, or a dropped connection (400)
    Invalid(String),
}

impl HttpReadError {
    /// The HTTP status that best describes this error
    pub(crate) fn status(&self) -> u16 {
        match self {
            Self::BodyTooLarge { .. } => 413,
            Self::HeadersTooLarge => 431,
            Self::Invalid(_) => 400,
        }
    }
}

impl std::fmt::Display for HttpReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BodyTooLarge { limit } if limit % (1024 * 1024) == 0 => write!(
                f,
                "request body is larger than the {} MiB limit",
                limit / (1024 * 1024)
            ),
            Self::BodyTooLarge { limit } => {
                write!(f, "request body is larger than the {limit} byte limit")
            }
            Self::HeadersTooLarge => write!(
                f,
                "request headers are larger than the {} KiB limit",
                MAX_HEADER_BYTES / 1024
            ),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl From<HttpReadError> for String {
    fn from(error: HttpReadError) -> Self {
        error.to_string()
    }
}

fn http_error(message: impl Into<String>) -> HttpReadError {
    HttpReadError::Invalid(message.into())
}

/// Compare two byte strings in time that depends only on their lengths
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// A request read by [`read_http_request_limited`]
pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// A request's line and headers, read by [`read_http_request_head`]
pub(crate) struct HttpRequestHead {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) framing: BodyFraming,
}

/// How a request says where its body ends
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyFraming {
    /// `Content-Length`, or 0 without one
    Length(u64),
    /// `Transfer-Encoding: chunked`
    Chunked,
}

/// Read one HTTP/1.1 request whose body has a `Content-Length` of at most
/// `max_body` bytes
pub(crate) async fn read_http_request_limited<S>(
    stream: &mut S,
    max_body: usize,
) -> Result<HttpRequest, HttpReadError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let head = read_http_request_head(&mut reader).await?;
    if head.framing == BodyFraming::Chunked {
        return Err(http_error("chunked request bodies are not supported here"));
    }
    let mut incoming = BodyReader::new(reader, head.framing, Some(max_body as u64));
    let body = incoming.read_all().await?;
    Ok(HttpRequest {
        method: head.method,
        target: head.target,
        headers: head.headers,
        body,
    })
}

/// Read one HTTP/1.1 request up to its body, which [`BodyReader`] reads
pub(crate) async fn read_http_request_head<R>(
    reader: &mut R,
) -> Result<HttpRequestHead, HttpReadError>
where
    R: AsyncBufRead + Unpin,
{
    let request_line = read_line_limited(reader, MAX_HEADER_BYTES).await?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let target = parts.next().unwrap_or_default().to_string();
    let version = parts.next().unwrap_or_default();
    if method.is_empty() || !target.starts_with('/') || !version.starts_with("HTTP/1.") {
        return Err(http_error("invalid HTTP request line"));
    }

    let mut headers = Vec::new();
    let mut header_bytes = request_line.len();
    let mut content_length = None;
    let mut chunked = false;
    loop {
        let line = read_line_limited(reader, MAX_HEADER_BYTES - header_bytes).await?;
        header_bytes += line.len();
        if line == "\r\n" || line == "\n" {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| http_error("invalid HTTP header"))?;
        let (name, value) = (name.trim().to_string(), value.trim().to_string());
        if name.eq_ignore_ascii_case("content-length") {
            let length = value
                .parse()
                .map_err(|_| http_error("invalid content-length"))?;
            if content_length.replace(length).is_some() {
                return Err(http_error("duplicate content-length"));
            }
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(http_error(
                    "only the chunked transfer-encoding is supported",
                ));
            }
            if std::mem::replace(&mut chunked, true) {
                return Err(http_error("duplicate transfer-encoding"));
            }
        }
        headers.push((name, value));
    }
    let framing = match (chunked, content_length) {
        // Two servers could disagree about where such a request ends
        (true, Some(_)) => {
            return Err(http_error(
                "request has both content-length and transfer-encoding",
            ));
        }
        (true, None) => BodyFraming::Chunked,
        (false, None) if matches!(method.as_str(), "POST" | "PUT" | "PATCH") => {
            return Err(http_error(format!(
                "{method} requests must include content-length or be chunked"
            )));
        }
        (false, length) => BodyFraming::Length(length.unwrap_or(0)),
    };
    Ok(HttpRequestHead {
        method,
        target,
        headers,
        framing,
    })
}

/// Reads a request body piece by piece, without its framing
pub(crate) struct BodyReader<R> {
    reader: R,
    /// Bytes left in the body, or in the current chunk if it is chunked
    remaining: u64,
    /// `None` unless the body is chunked
    chunks: Option<ChunkState>,
    limit: Option<u64>,
}

struct ChunkState {
    /// Bytes in the chunks announced so far
    total: u64,
    /// Whether the line break after a chunk's data is still to be read
    in_chunk: bool,
    ended: bool,
}

impl<R: AsyncBufRead + Unpin> BodyReader<R> {
    pub(crate) fn new(reader: R, framing: BodyFraming, limit: Option<u64>) -> Self {
        let (remaining, chunks) = match framing {
            BodyFraming::Length(length) => (length, None),
            BodyFraming::Chunked => {
                let state = ChunkState {
                    total: 0,
                    in_chunk: false,
                    ended: false,
                };
                (0, Some(state))
            }
        };
        Self {
            reader,
            remaining,
            chunks,
            limit,
        }
    }

    /// Fails if the headers or the chunks so far announce a body larger than
    /// the limit
    pub(crate) fn check_length(&self) -> Result<(), HttpReadError> {
        let size = self.chunks.as_ref().map_or(self.remaining, |s| s.total);
        match self.limit {
            Some(limit) if size > limit => Err(HttpReadError::BodyTooLarge { limit }),
            _ => Ok(()),
        }
    }

    /// Accepts a body of at most `limit` bytes from here on, or fewer if that
    /// was the limit already
    pub(crate) fn lower_limit(&mut self, limit: u64) {
        self.limit = Some(self.limit.map_or(limit, |current| current.min(limit)));
    }

    /// Lets a body that is only read to be dropped be any size
    pub(crate) fn lift_limit(&mut self) {
        self.limit = None;
    }

    /// The next bytes of the body, never empty, or `None` once it is complete
    pub(crate) async fn next(&mut self) -> Result<Option<Vec<u8>>, HttpReadError> {
        if self.remaining == 0 && !self.next_chunk().await? {
            return Ok(None);
        }
        let available = self
            .reader
            .fill_buf()
            .await
            .map_err(|error| http_error(format!("failed to read request body: {error}")))?;
        if available.is_empty() {
            return Err(http_error("connection closed while reading request body"));
        }
        let size = available
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let piece = available[..size].to_vec();
        self.reader.consume(size);
        self.remaining -= size as u64;
        Ok(Some(piece))
    }

    /// The whole body, or an error without reading further than its limit
    pub(crate) async fn read_all(&mut self) -> Result<Vec<u8>, HttpReadError> {
        self.check_length()?;
        let mut body = Vec::new();
        while let Some(piece) = self.next().await? {
            body.extend(piece);
        }
        Ok(body)
    }

    /// Reads up to the next chunk's data. False if the body is complete.
    async fn next_chunk(&mut self) -> Result<bool, HttpReadError> {
        let Some(state) = &mut self.chunks else {
            return Ok(false);
        };
        if state.ended {
            return Ok(false);
        }
        if std::mem::take(&mut state.in_chunk) {
            let line = read_line_limited(&mut self.reader, MAX_HEADER_BYTES).await?;
            if line != "\r\n" && line != "\n" {
                return Err(http_error("invalid chunk in request body"));
            }
        }
        let line = read_line_limited(&mut self.reader, MAX_HEADER_BYTES).await?;
        // Extensions may follow the size
        let size = line.split(';').next().unwrap_or_default().trim();
        // `from_str_radix` would also take a sign
        if !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(http_error("invalid chunk size in request body"));
        }
        let size = u64::from_str_radix(size, 16)
            .map_err(|_| http_error("invalid chunk size in request body"))?;
        if size == 0 {
            // Trailers, which are dropped
            let mut trailer_bytes = 0;
            loop {
                let line =
                    read_line_limited(&mut self.reader, MAX_HEADER_BYTES - trailer_bytes).await?;
                trailer_bytes += line.len();
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            state.ended = true;
            return Ok(false);
        }
        state.in_chunk = true;
        state.total = state.total.saturating_add(size);
        self.remaining = size;
        self.check_length()?;
        Ok(true)
    }
}

pub(crate) async fn read_line_limited<R>(
    reader: &mut R,
    remaining: usize,
) -> Result<String, HttpReadError>
where
    R: AsyncBufRead + Unpin,
{
    if remaining == 0 {
        return Err(HttpReadError::HeadersTooLarge);
    }
    let mut line = Vec::with_capacity(remaining.min(1024));
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|error| http_error(format!("failed to read HTTP request: {error}")))?;
        if available.is_empty() {
            return Err(http_error("connection closed while reading HTTP request"));
        }
        let consumed = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        if consumed > remaining.saturating_sub(line.len()) {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let complete = available[consumed - 1] == b'\n';
        line.extend_from_slice(&available[..consumed]);
        reader.consume(consumed);
        if complete {
            break;
        }
    }
    String::from_utf8(line).map_err(|_| http_error("HTTP request headers are not valid UTF-8"))
}
