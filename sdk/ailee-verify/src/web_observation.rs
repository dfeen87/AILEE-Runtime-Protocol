//! Explicit, bounded public HTTPS observation. The content and observation
//! digest are local evidence, never a signature from the publisher.
use ailee_verify::{
    crypto::sha256_hex,
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use http::header::{
    HeaderMap, HeaderName, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRAILER,
    TRANSFER_ENCODING,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    sync::{mpsc, Arc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use url::{Host, Url};

const PROFILE: &str = "ailee-web-observation/1";
const SNAPSHOT: &str = "ailee-web-snapshot/1";
const MAX_URL: usize = 2048;
const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 32768;
const MAX_DNS_ANSWERS: usize = 32;
pub(crate) const MAX_SNAPSHOT: u64 = 2 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(12);
const DNS_DEADLINE: Duration = Duration::from_secs(3);
const ERR: &str = "ERR_WEB_OBSERVATION";

fn error(detail: &'static str) -> VerifyError {
    VerifyError::new(ERR, detail)
}

fn url_policy(input: &str) -> Result<Url> {
    need(
        input.len() <= MAX_URL
            && input.starts_with("https://")
            && input.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'),
        ERR,
        "expected an explicit ASCII HTTPS URL without whitespace or backslashes",
    )?;
    // Reject userinfo even when empty; URL parsing may normalize it away.
    let authority = input[8..].split(['/', '?', '#']).next().unwrap_or("");
    need(
        !authority.contains('@') && !authority.contains('%') && !authority.is_empty(),
        ERR,
        "userinfo or missing authority",
    )?;
    // Reject ambiguous encodings before the URL parser normalizes them away.
    need(
        authority
            .split_once(':')
            .is_none_or(|(_, port)| port == "443")
            || authority.starts_with('['),
        ERR,
        "noncanonical HTTPS port",
    )?;
    for (i, _) in input.match_indices('%') {
        let byte = input
            .get(i + 1..i + 3)
            .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| u8::from_str_radix(s, 16).ok())
            .ok_or_else(|| error("invalid path escape"))?;
        need(
            !byte.is_ascii_control() && byte != b'\\',
            ERR,
            "unsafe path escape",
        )?;
    }
    let url = Url::parse(input).map_err(|_| error("invalid URL"))?;
    need(
        url.scheme() == "https"
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.as_str().len() <= MAX_URL,
        ERR,
        "HTTPS port 443 only; query strings, fragments, and credentials are not accepted",
    )?;
    let Some(Host::Domain(host)) = url.host() else {
        return Err(error("IP literals and missing DNS hostnames are denied"));
    };
    // Closed profile: no trailing dots/empty labels, local search names,
    // special-use suffixes or private naming conventions.
    need(
        host.len() <= 253
            && host.contains('.')
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && ![
                "localhost",
                "local",
                "internal",
                "lan",
                "home",
                "corp",
                "onion",
                "test",
                "invalid",
                "example",
                "alt",
                "arpa",
            ]
            .iter()
            .any(|s| host == *s || host.ends_with(&format!(".{s}"))),
        ERR,
        "only fully qualified public DNS names are accepted",
    )?;
    Ok(url)
}

// Deliberately narrower than every possible publicly routable address. Reject
// all IANA special-purpose ranges we need not support, including mapped/NAT64,
// transition, benchmarking and documentation addresses.
fn prefix4(ip: Ipv4Addr, network: [u8; 4], bits: u32) -> bool {
    let mask = u32::MAX << (32 - bits);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(network)) & mask
}
fn prefix6(ip: Ipv6Addr, network: u128, bits: u32) -> bool {
    let mask = u128::MAX << (128 - bits);
    u128::from(ip) & mask == network & mask
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            ![
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([100, 64, 0, 0], 10),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([192, 88, 99, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([224, 0, 0, 0], 3),
                // AS112, AMT and other special-purpose infrastructure.
                ([192, 31, 196, 0], 24),
                ([192, 52, 193, 0], 24),
                ([192, 175, 48, 0], 24),
            ]
            .iter()
            .any(|(p, n)| prefix4(v, *p, *n))
        }
        IpAddr::V6(v) => {
            prefix6(v, 0x2000_u128 << 112, 3)
                && ![
                    (0x2001_u128 << 112, 23),
                    (0x20010db8_u128 << 96, 32),
                    (0x2002_u128 << 112, 16),
                    (0x3fff_u128 << 112, 20),
                    (0x2620004f8000_u128 << 80, 48),
                ]
                .iter()
                .any(|(p, n)| prefix6(v, *p, *n))
        }
    }
}

fn checked_answers(addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
    need(
        !addrs.is_empty()
            && addrs.len() <= MAX_DNS_ANSWERS
            && addrs.iter().all(|a| {
                a.port() == 443
                    && public_ip(a.ip())
                    && !matches!(a, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0)
            }),
        ERR,
        "DNS answer set was empty, oversized, or contained a non-public destination",
    )?;
    let mut unique = Vec::new();
    for addr in addrs {
        if !unique.contains(&addr) {
            unique.push(addr);
        }
    }
    Ok(unique)
}

fn resolve_public(host: &str, deadline: Instant) -> Result<Vec<SocketAddr>> {
    let end = deadline.min(Instant::now() + DNS_DEADLINE);
    let host = format!("{host}.");
    let (tx, rx) = mpsc::sync_channel(1);
    // A blocking OS lookup may outlive the wait. Do not accumulate detached
    // workers across repeated explorer actions.
    use std::sync::atomic::{AtomicBool, Ordering};
    static PENDING: AtomicBool = AtomicBool::new(false);
    need(
        !PENDING.swap(true, Ordering::AcqRel),
        ERR,
        "previous DNS lookup still pending",
    )?;
    std::thread::Builder::new()
        .name("ailee-dns".into())
        .spawn(move || {
            let a = (host.as_str(), 443)
                .to_socket_addrs()
                .map(|it| it.take(MAX_DNS_ANSWERS + 1).collect::<Vec<_>>());
            PENDING.store(false, Ordering::Release);
            let _ = tx.send(a);
        })
        .map_err(|_| {
            PENDING.store(false, Ordering::Release);
            error("cannot start DNS lookup")
        })?;
    let addrs = rx
        .recv_timeout(end.saturating_duration_since(Instant::now()))
        .map_err(|_| error("DNS resolution deadline exceeded"))?
        .map_err(|_| error("DNS resolution failed"))?;
    checked_answers(addrs)
}

#[derive(Clone)]
struct PinnedResolver {
    host: String,
    addresses: Vec<SocketAddr>,
}
impl PinnedResolver {
    fn resolve(&self, host: &str) -> Result<&[SocketAddr]> {
        need(host == self.host, ERR, "unapproved DNS host")?;
        Ok(&self.addresses)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    profile: String,
    url: String,
    observed_at_unix_seconds: u64,
    remote_ip: IpAddr,
    status_code: u16,
    #[serde(deserialize_with = "required_option")]
    media_type: Option<String>,
    body_bytes: usize,
    body_sha256: String,
    tls_leaf_certificate_sha256: String,
    redirect_not_followed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: String,
    observation: Observation,
    observation_sha256: String,
    body_base64: String,
}

fn required_option<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}
fn is_redirect(status: u16) -> bool {
    matches!(status, 300 | 301 | 302 | 303 | 305 | 307 | 308)
}
pub(crate) fn lower_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

fn observation_hash(observation: &Observation) -> Result<String> {
    // Closed typed structure fixes field order and encoding for v1. This is
    // a digest of a local claim, not a signature or chain commitment.
    let canonical = serde_json::to_vec(observation).map_err(|_| error("observation encoding"))?;
    let mut bytes = b"ailee-web-observation/1\0".to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(sha256_hex(&bytes))
}

fn safe_media_type(s: &str) -> bool {
    s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

fn validate_observation(o: &Observation) -> Result<()> {
    need(
        o.profile == PROFILE
            && url_policy(&o.url)?.as_str() == o.url
            && o.observed_at_unix_seconds > 0
            && public_ip(o.remote_ip)
            && (200..=599).contains(&o.status_code)
            && o.media_type.as_deref().is_none_or(safe_media_type)
            && o.body_bytes <= MAX_BODY
            && (!matches!(o.status_code, 204 | 205 | 304) || o.body_bytes == 0)
            && lower_digest(&o.body_sha256)
            && lower_digest(&o.tls_leaf_certificate_sha256)
            && o.redirect_not_followed == is_redirect(o.status_code),
        ERR,
        "unsupported or malformed observation",
    )
}

/// Replay only the recorded metadata. No response body or live session is implied.
#[cfg(unix)]
pub(crate) fn retained_claim(bytes: &[u8]) -> Result<String> {
    let claim: Observation = crate::web_io::named(bytes).ok_or_else(|| error("invalid claim"))?;
    validate_observation(&claim)?;
    observation_hash(&claim)
}

fn one_header(headers: &HeaderMap, name: HeaderName) -> Result<Option<String>> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    need(values.next().is_none(), ERR, "ambiguous response header")?;
    first
        .to_str()
        .map(|v| Some(v.to_owned()))
        .map_err(|_| error("non-ASCII response header"))
}

fn validate_headers(headers: &HeaderMap) -> Result<(Option<String>, Option<usize>)> {
    let bytes = headers
        .iter()
        .try_fold(0usize, |n, (k, v)| {
            n.checked_add(k.as_str().len() + v.as_bytes().len() + 4)
        })
        .ok_or_else(|| error("response headers exceed bound"))?;
    need(
        bytes <= MAX_HEADER_BYTES && headers.len() <= 100,
        ERR,
        "response headers exceed bound",
    )?;
    let encoding = one_header(headers, CONTENT_ENCODING)?;
    need(
        encoding
            .as_deref()
            .is_none_or(|s| s.eq_ignore_ascii_case("identity")),
        ERR,
        "compressed response refused",
    )?;
    let content_type = one_header(headers, CONTENT_TYPE)?;
    need(
        content_type.as_deref().is_none_or(safe_media_type),
        ERR,
        "unsupported content type",
    )?;
    need(
        !(headers.contains_key(CONTENT_LENGTH) && headers.contains_key(TRANSFER_ENCODING)),
        ERR,
        "ambiguous response framing",
    )?;
    let transfer = one_header(headers, TRANSFER_ENCODING)?;
    need(
        transfer
            .as_deref()
            .is_none_or(|s| s.eq_ignore_ascii_case("chunked"))
            && !headers.contains_key(TRAILER),
        ERR,
        "unsupported transfer coding or trailer",
    )?;
    let length = one_header(headers, CONTENT_LENGTH)?
        .map(|s| {
            need(
                !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
                ERR,
                "invalid content length",
            )?;
            s.parse::<usize>()
                .map_err(|_| error("invalid content length"))
        })
        .transpose()?;
    need(
        length.is_none_or(|n| n <= MAX_BODY),
        ERR,
        "response body exceeds 1 MiB",
    )?;
    Ok((content_type, length))
}

// This observation profile uses conventional TLS 1.2/1.3, not PQ TLS.
#[allow(deprecated)]
fn tls_config() -> Result<rustls::ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|_| error("TLS configuration failed"))?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

// Inspect framing before any client can normalize conflicting fields away.
// One origin-form request per authenticated socket. No proxy, pooling, redirect,
// decompression, credentials, retry after sending, or secondary DNS lookup.
struct Response {
    status: u16,
    media: Option<String>,
    body: Vec<u8>,
}

async fn line(reader: &mut (impl AsyncBufRead + Unpin), budget: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(budget as u64)
        .read_until(b'\n', &mut bytes)
        .await
        .map_err(|_| error("response framing read failed"))?;
    need(
        bytes.ends_with(b"\r\n") && !bytes[..bytes.len() - 2].contains(&b'\r'),
        ERR,
        "incomplete or oversized HTTP line",
    )?;
    Ok(bytes)
}

async fn read_response(input: impl tokio::io::AsyncRead + Unpin) -> Result<Response> {
    let mut reader = BufReader::new(input);
    let mut head = Vec::new();
    loop {
        let part = line(&mut reader, MAX_HEADER_BYTES - head.len()).await?;
        head.extend_from_slice(&part);
        if part == b"\r\n" {
            break;
        }
    }
    let mut fields = [httparse::EMPTY_HEADER; 100];
    let mut parsed = httparse::Response::new(&mut fields);
    need(
        parsed.parse(&head) == Ok(httparse::Status::Complete(head.len()))
            && parsed.version == Some(1),
        ERR,
        "malformed HTTP/1.1 response",
    )?;
    let status = parsed.code.ok_or_else(|| error("missing HTTP status"))?;
    need(
        (200..=599).contains(&status),
        ERR,
        "expected final HTTP response",
    )?;
    let mut headers = HeaderMap::new();
    for field in parsed.headers.iter() {
        headers.append(
            HeaderName::from_bytes(field.name.as_bytes()).map_err(|_| error("invalid field"))?,
            HeaderValue::from_bytes(field.value).map_err(|_| error("invalid field value"))?,
        );
    }
    let (media, length) = validate_headers(&headers)?;
    let chunked = headers.contains_key(TRANSFER_ENCODING);
    let mut body = Vec::new();
    let incomplete = |_| error("HTTPS response incomplete");
    if matches!(status, 204 | 304) {
        // A 304 may describe the selected representation's length.
        need(
            !chunked && (status == 304 || length.is_none()),
            ERR,
            "unexpected no-content framing",
        )?;
    } else if let Some(n) = length {
        body.resize(n, 0);
        reader.read_exact(&mut body).await.map_err(incomplete)?;
    } else {
        need(chunked, ERR, "close-delimited response refused")?;
        let mut count = 0;
        loop {
            // Restrict chunk framing as well as decoded bytes. No extensions or trailers.
            let size = line(&mut reader, 18).await?;
            let digits = &size[..size.len() - 2];
            need(
                !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit),
                ERR,
                "invalid chunk size",
            )?;
            let n = std::str::from_utf8(digits)
                .ok()
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .ok_or_else(|| error("chunk size overflow"))?;
            if n == 0 {
                need(
                    line(&mut reader, 2).await? == b"\r\n",
                    ERR,
                    "unexpected trailer",
                )?;
                break;
            }
            count += 1;
            let offset = body.len();
            need(
                count <= 8192 && n <= MAX_BODY - offset,
                ERR,
                "chunk count or response body exceeds bound",
            )?;
            body.resize(offset + n, 0);
            reader
                .read_exact(&mut body[offset..])
                .await
                .map_err(incomplete)?;
            need(
                line(&mut reader, 2).await? == b"\r\n",
                ERR,
                "missing chunk terminator",
            )?;
        }
    }
    need(
        status != 205 || body.is_empty(),
        ERR,
        "unexpected reset content body",
    )?;
    Ok(Response {
        status,
        media,
        body,
    })
}

async fn exchange(
    url: &Url,
    pins: &PinnedResolver,
    tls: rustls::ClientConfig,
    deadline: Instant,
) -> Result<(SocketAddr, String, Response)> {
    let host = url.host_str().ok_or_else(|| error("missing host"))?;
    let addresses = pins.resolve(host)?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| error("invalid TLS hostname"))?;
    let connect_end = deadline.min(Instant::now() + Duration::from_secs(5));
    let (remote, mut stream) = tokio::time::timeout_at(connect_end.into(), async {
        let socket = TcpStream::connect(addresses)
            .await
            .map_err(|_| error("HTTPS connect failed"))?;
        let remote = socket
            .peer_addr()
            .map_err(|_| error("remote address unavailable"))?;
        need(
            addresses.contains(&remote),
            ERR,
            "unapproved connected peer",
        )?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, socket)
            .await
            .map_err(|_| error("TLS authentication failed"))?;
        Ok::<_, VerifyError>((remote, stream))
    })
    .await
    .map_err(|_| error("HTTPS connect timeout"))??;
    let leaf = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| error("TLS peer certificate unavailable"))?;
    let fingerprint = sha256_hex(leaf.as_ref());
    let request=format!("GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ailee-verify-web-observation/1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",url.path());
    need(
        Instant::now() < deadline,
        ERR,
        "observation deadline exceeded",
    )?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| error("HTTPS request failed"))?;
    stream
        .flush()
        .await
        .map_err(|_| error("HTTPS flush failed"))?;
    Ok((remote, fingerprint, read_response(stream).await?))
}

async fn fetch(
    url: Url,
    addresses: Vec<SocketAddr>,
    deadline: Instant,
) -> Result<(Observation, Vec<u8>)> {
    let host = url
        .host_str()
        .ok_or_else(|| error("missing host"))?
        .to_owned();
    let pins = PinnedResolver {
        host,
        addresses: checked_answers(addresses)?,
    };
    let (
        remote,
        tls_leaf_certificate_sha256,
        Response {
            status: status_code,
            media: media_type,
            body,
        },
    ) = exchange(&url, &pins, tls_config()?, deadline).await?;
    let observed_at_unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("local observation clock unavailable"))?
        .as_secs();
    let observation = Observation {
        profile: PROFILE.into(),
        url: url.to_string(),
        observed_at_unix_seconds,
        remote_ip: remote.ip(),
        status_code,
        media_type,
        body_bytes: body.len(),
        body_sha256: sha256_hex(&body),
        tls_leaf_certificate_sha256,
        redirect_not_followed: is_redirect(status_code),
    };
    validate_observation(&observation)?;
    Ok((observation, body))
}

fn report(o: &Observation, live: bool, pin: Option<&str>) -> Result<Value> {
    if let Some(pin) = pin {
        need(
            lower_digest(pin) && pin == o.body_sha256,
            ERR,
            "independent content digest mismatch",
        )?;
    }
    Ok(json!({
        "version": PROFILE,
        "assessment": if live { "local_https_observation" } else { "offline_snapshot_consistency" },
        "observation": o,
        "observation_sha256": observation_hash(o)?,
        "body_digest_matched": true,
        "independent_content_digest_matched": pin.map(|_| true),
        "live_https_peer_authenticated": live,
        "historical_capture_authenticated": false,
        "redirect_followed": false,
        "publisher_identity_verified": false,
        "publisher_claims_verified": false,
        "historical_time_verified": false,
        "bitcoin_anchor_verified": false,
        "operational_authority": false,
    }))
}

/// In-memory evidence session: a single acquired response (or checked file),
/// its exact body bytes and assessment, never mutable by SQL or UI actions.
#[derive(Clone)]
pub(crate) struct WebCapture {
    observation: Observation,
    body: Vec<u8>,
    report: Value,
    source: &'static str,
}

impl WebCapture {
    pub(crate) fn content(&self) -> (&[u8], &str) {
        (&self.body, &self.observation.body_sha256)
    }
    pub(crate) fn report(&self) -> &Value {
        &self.report
    }
    pub(crate) fn source(&self) -> &'static str {
        self.source
    }
    pub(crate) fn snapshot_json(&self) -> Result<Value> {
        let snapshot = Snapshot {
            version: SNAPSHOT.into(),
            observation_sha256: observation_hash(&self.observation)?,
            observation: self.observation.clone(),
            body_base64: STANDARD.encode(&self.body),
        };
        serde_json::to_value(&snapshot).map_err(|_| error("snapshot encoding failed"))
    }
}

pub fn inspect_url(input: &str, include_snapshot: bool) -> Result<Value> {
    let capture = capture_url(input)?;
    if include_snapshot {
        capture.snapshot_json()
    } else {
        Ok(capture.report)
    }
}

pub(crate) fn capture_url(input: &str) -> Result<WebCapture> {
    let deadline = Instant::now() + DEADLINE;
    let url = url_policy(input)?;
    let answers = resolve_public(
        url.host_str().ok_or_else(|| error("missing host"))?,
        deadline,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| error("network runtime unavailable"))?;
    let (o, body) = runtime.block_on(async {
        tokio::time::timeout_at(deadline.into(), fetch(url, answers, deadline))
            .await
            .map_err(|_| error("observation deadline exceeded"))?
    })?;
    need(
        Instant::now() < deadline,
        ERR,
        "observation deadline exceeded",
    )?;
    let report = report(&o, true, None)?;
    Ok(WebCapture {
        observation: o,
        body,
        report,
        source: "inspect-url",
    })
}

pub fn inspect_snapshot(path: &Path, pin: Option<&str>) -> Result<Value> {
    Ok(load_snapshot(path, pin)?.report)
}

pub(crate) fn load_snapshot(path: &Path, pin: Option<&str>) -> Result<WebCapture> {
    let bytes = read_bounded(path, MAX_SNAPSHOT, false)
        .map_err(|_| error("cannot read bounded snapshot"))?;
    snapshot_bytes(&bytes, pin)
}

pub(crate) fn snapshot_bytes(bytes: &[u8], pin: Option<&str>) -> Result<WebCapture> {
    need(
        bytes.len() as u64 <= MAX_SNAPSHOT,
        ERR,
        "snapshot exceeds bound",
    )?;
    let snapshot: Snapshot =
        crate::web_io::named(bytes).ok_or_else(|| error("invalid snapshot schema"))?;
    need(
        snapshot.version == SNAPSHOT,
        ERR,
        "unsupported snapshot version",
    )?;
    let o = &snapshot.observation;
    validate_observation(o)?;
    need(
        snapshot.observation_sha256 == observation_hash(o)?,
        ERR,
        "observation digest mismatch",
    )?;
    need(
        snapshot.body_base64.len() <= MAX_BODY.div_ceil(3) * 4,
        ERR,
        "snapshot body exceeds bound",
    )?;
    let body = STANDARD
        .decode(&snapshot.body_base64)
        .map_err(|_| error("invalid snapshot body encoding"))?;
    need(
        body.len() == o.body_bytes
            && sha256_hex(&body) == o.body_sha256
            && STANDARD.encode(&body) == snapshot.body_base64,
        ERR,
        "snapshot body digest or length mismatch",
    )?;
    // All recorded TLS, clock and origin metadata remain untrusted historical
    // assertions. Recomputing a local hash cannot authenticate the fetch.
    let report = report(o, false, pin)?;
    Ok(WebCapture {
        observation: snapshot.observation,
        body,
        report,
        source: "inspect-web-snapshot",
    })
}

/// Compare two independently rehashed snapshots of exactly the same URL.
/// Their local clock and origin claims remain unauthenticated.
pub fn compare_snapshots(
    first: &Path,
    second: &Path,
    first_pin: Option<&str>,
    second_pin: Option<&str>,
) -> Result<Value> {
    let a = load_snapshot(first, first_pin)?;
    let b = load_snapshot(second, second_pin)?;
    compare_captures(&a, &b)
}

/// Reuse the exact in-memory capture, not a second network or file read.
pub(crate) fn compare_captures(first: &WebCapture, second: &WebCapture) -> Result<Value> {
    let a = first.report();
    let b = second.report();
    let left = &a["observation"];
    let right = &b["observation"];
    need(left["url"] == right["url"], ERR, "snapshot URLs differ")?;
    let lt = left["observed_at_unix_seconds"]
        .as_u64()
        .ok_or_else(|| error("invalid observation clock"))?;
    let rt = right["observed_at_unix_seconds"]
        .as_u64()
        .ok_or_else(|| error("invalid observation clock"))?;
    let order = if lt < rt {
        "first_claims_earlier"
    } else if lt > rt {
        "second_claims_earlier"
    } else {
        "equal_claimed_seconds"
    };
    Ok(json!({
        "version": "ailee-web-snapshot-comparison/1",
        "assessment": if first.source() == "inspect-web-snapshot" && second.source() == "inspect-web-snapshot" {
            "offline_snapshot_comparison"
        } else { "local_observation_comparison" },
        "first": a, "second": b,
        "same_body_digest": left["body_sha256"] == right["body_sha256"],
        "same_status_code": left["status_code"] == right["status_code"],
        "same_tls_leaf_digest": left["tls_leaf_certificate_sha256"] == right["tls_leaf_certificate_sha256"],
        "claimed_timestamp_order": order,
        "historical_capture_authenticated": false,
        "historical_time_verified": false,
        "website_continuity_verified": false,
        "publisher_claims_verified": false,
        "bitcoin_anchor_verified": false,
        "operational_authority": false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn url_rejects_direct_or_disguised_local_routes() {
        for bad in [
            "http://example.org",
            "https://127.0.0.1",
            "https://2130706433",
            "https://0x7f000001",
            "https://[::1]",
            "https://localhost",
            "https://demo.local",
            "https://foo.home.arpa",
            "https://example.org@evil.org",
            "https://@example.org",
            "https://example.org:444",
            "https://example.org/?token=abc",
            "https://example.org/#frag",
            "https://example.org\\@localhost/a",
            "https:///example.org",
            "https://example.org./",
            "https://example.org\n",
        ] {
            assert!(url_policy(bad).is_err(), "{bad}");
        }
        assert_eq!(
            url_policy("https://EXAMPLE.org:443/a").unwrap().as_str(),
            "https://example.org/a"
        );
    }
    #[test]
    fn all_dns_answers_must_pass_public_policy() {
        for bad in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2001::1",
            "2002::1",
            "3fff::1",
            "ff02::1",
        ] {
            assert!(!public_ip(bad.parse().unwrap()), "{bad}");
        }
        let a: SocketAddr = "8.8.8.8:443".parse().unwrap();
        assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(checked_answers(vec![]).is_err());
        assert!(checked_answers(vec![a; 33]).is_err());
        assert!(checked_answers(vec![a, "127.0.0.1:443".parse().unwrap()]).is_err());
        assert!(checked_answers(vec!["8.8.8.8:80".parse().unwrap()]).is_err());
        assert_eq!(checked_answers(vec![a, a]).unwrap(), vec![a]);
    }
    #[test]
    fn resolver_only_returns_prevalidated_destinations() {
        let a: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let r = PinnedResolver {
            host: "example.org".into(),
            addresses: vec![a],
        };
        assert_eq!(r.resolve("example.org").unwrap(), &[a]);
        assert!(r.resolve("other.example.org").is_err());
    }
    #[test]
    fn response_limits_and_ambiguous_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, "1048577".parse().unwrap());
        assert!(validate_headers(&headers).is_err());
        headers.clear();
        headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        assert!(validate_headers(&headers).is_err());
        headers.clear();
        headers.append(CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.append(CONTENT_TYPE, "text/html".parse().unwrap());
        assert!(validate_headers(&headers).is_err());
        headers.clear();
        headers.insert(CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.insert(CONTENT_LENGTH, "3".parse().unwrap());
        assert_eq!(
            validate_headers(&headers).unwrap(),
            (Some("text/plain".into()), Some(3))
        );
        headers.insert(CONTENT_LENGTH, MAX_BODY.to_string().parse().unwrap());
        assert!(validate_headers(&headers).is_ok());
    }

    #[test]
    fn bounded_chunk_framing_and_body_limits() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let check = |body: &[u8]| {
            let mut msg = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            msg.extend_from_slice(body);
            rt.block_on(read_response(msg.as_slice()))
        };
        let mut exact = b"100000\r\n".to_vec();
        exact.resize(exact.len() + MAX_BODY, 0);
        exact.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(check(&exact).unwrap().body.len(), MAX_BODY);
        for bad in [
            b"100001\r\n".as_slice(),
            b"ffffffffffffffff\r\n",
            b"0\r\nx: y\r\n\r\n",
            b"1;x=y\r\nx\r\n0\r\n\r\n",
            b"2\r\nx\r\n0\r\n\r\n",
        ] {
            assert!(check(bad).is_err());
        }
        let mut many = b"1\r\na\r\n".repeat(8193);
        many.extend_from_slice(b"0\r\n\r\n");
        assert!(check(&many).is_err());
        let oversized = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\nContent-Length: 0\r\n\r\n",
            "a".repeat(MAX_HEADER_BYTES)
        );
        assert!(rt.block_on(read_response(oversized.as_bytes())).is_err());
    }
    #[allow(deprecated)]
    fn tls_case(host: &str, wire: &'static [u8], drip: bool) -> Result<(u16, Vec<u8>)> {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let ca = include_bytes!("../tests/fixtures/web-observation-v1/test-ca.der");
        let leaf = include_bytes!("../tests/fixtures/web-observation-v1/test-leaf.der");
        let key = include_bytes!("../tests/fixtures/web-observation-v1/test-leaf-key.der");
        #[derive(Debug)]
        struct FixtureTime;
        impl rustls::time_provider::TimeProvider for FixtureTime {
            fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
                // Fixed synthetic time inside the retained certificate validity period.
                Some(rustls::pki_types::UnixTime::since_unix_epoch(
                    Duration::from_secs(1893456000),
                ))
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!public_ip(addr.ip()));
        assert!(url_policy(&format!("https://{host}:{}", addr.port())).is_err());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.to_vec())],
                PrivatePkcs8KeyDer::from(key.to_vec()).into(),
            )
            .unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("local TLS accept: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::new(server)).unwrap(),
                stream,
            );
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            if !request.starts_with(b"GET / HTTP/1.1") {
                return false;
            }
            if drip {
                for chunk in wire.chunks(8) {
                    if tls.write_all(chunk).is_err() {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            } else {
                let _ = tls.write_all(wire);
            }
            tls.conn.send_close_notify();
            let _ = tls.flush();
            true
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.to_vec())).unwrap();
        let config =
            rustls::ClientConfig::builder_with_details(provider.clone(), Arc::new(FixtureTime))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(async {
            let left = if drip {
                Duration::from_millis(160)
            } else {
                Duration::from_secs(3)
            };
            let deadline = Instant::now() + left;
            let url = Url::parse(&format!("https://{host}/")).unwrap();
            let pins = PinnedResolver {
                host: host.into(),
                addresses: vec![addr],
            };
            let (remote, hash, resp) =
                tokio::time::timeout_at(deadline.into(), exchange(&url, &pins, config, deadline))
                    .await
                    .map_err(|_| error("deadline exceeded"))??;
            assert_eq!(remote, addr);
            assert_eq!(hash, sha256_hex(leaf));
            Ok((resp.status, resp.body))
        });
        assert_eq!(server.join().unwrap(), host == "web-observation.test");
        result
    }
    #[test]
    fn actual_tls_client_does_not_follow_redirect_or_accept_wrong_hostname() {
        let wire=b"HTTP/1.1 302 Found\r\nLocation: https://not-permitted.invalid/\r\nContent-Length: 2\r\nConnection: close\r\n\r\ngo";
        assert_eq!(
            tls_case("web-observation.test", wire, false).unwrap(),
            (302, b"go".to_vec())
        );
        assert!(tls_case("wrong.web-observation.test", wire, false).is_err());
    }

    #[test]
    fn review_ambiguous_port_and_malformed_path_escapes() {
        for bad in [
            "https://example.org:/",
            "https://example.org:00443/",
            "https://example.org/%",
            "https://example.org/%XZ",
            "https://example.org/%0d%0a",
            "https://example.org/%5C",
        ] {
            assert!(url_policy(bad).is_err(), "{bad}");
        }
        assert_eq!(
            url_policy("https://EXAMPLE.org:443/a%20b")
                .unwrap()
                .as_str(),
            "https://example.org/a%20b"
        );
    }
    #[test]
    fn review_pinned_resolver_cannot_change_answers_or_mix_ranges() {
        let v6 = "[2606:4700:4700::1111]:443".parse().unwrap();
        for bad in [
            "[::ffff:808:808]:443",
            "[2002:808:808::1]:443",
            "[3fff:fff::1]:443",
            "[2620:4f:8000::1]:443",
            "[64:ff9b:1::1]:443",
            "192.88.99.2:443",
            "100.127.255.255:443",
            "198.18.0.1:443",
        ] {
            assert!(
                checked_answers(vec![v6, bad.parse().unwrap()]).is_err(),
                "{bad}"
            );
        }
        let r = PinnedResolver {
            host: "web-observation.test".into(),
            addresses: checked_answers(vec![v6]).unwrap(),
        };
        for _ in 0..3 {
            assert_eq!(r.resolve("web-observation.test").unwrap(), &[v6]);
        }
    }
    #[test]
    fn review_tls_rejects_additional_codings_close_delimiting_and_truncation() {
        let check = |wire| tls_case("web-observation.test", wire, false);
        assert_eq!(
            check(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
                .unwrap()
                .1,
            b"ok"
        );
        let cases: &[&[u8]]=&[
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
          b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
          b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok",
          b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok",
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n",
          b"HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\nok",
          b"HTTP/1.1 205 Reset Content\r\nContent-Length: 2\r\n\r\nok",
          b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
        ];
        let accepted = cases
            .iter()
            .enumerate()
            .filter_map(|(i, w)| check(w).is_ok().then_some(i))
            .collect::<Vec<_>>();
        assert!(accepted.is_empty(), "accepted cases {accepted:?}");
    }
    #[test]
    fn review_tls_drip_does_not_renew_absolute_deadline() {
        let wire=b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n1234567812345678123456781234567812345678123456781234567812345678";
        assert!(tls_case("web-observation.test", wire, true).is_err());
    }
}
