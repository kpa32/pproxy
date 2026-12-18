//! HTTP CONNECT proxy client codec.

use base64::Engine as _;

/// Maximum size of an HTTP CONNECT response header block accepted by the hook.
pub const MAX_HEADER_LEN: usize = 16 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpError {
    #[error("代理响应头过大")]
    HeaderTooLarge,
    #[error("HTTP 代理响应格式错误")]
    Malformed,
    #[error("HTTP 代理返回错误状态: {0}")]
    Status(u16),
}

/// Build an HTTP CONNECT request.
///
/// `host` may be an IPv6 literal without brackets; the `Host` header and
/// request target are bracketed automatically.
pub fn connect_request(host: &str, port: u16, auth: Option<(&str, &str)>) -> Vec<u8> {
    let authority = crate::config::format_host_port(host, port);
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((username, password)) = auth
        && (!username.is_empty() || !password.is_empty())
    {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    req.into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectResponse {
    /// More bytes are needed before the header block is complete.
    NeedMore,
    /// 2xx response; `consumed` bytes (including trailing CRLFCRLF) are consumed.
    Success { consumed: usize },
    /// Non-2xx response.
    Failed { status: u16, consumed: usize },
}

/// Parse a buffered HTTP CONNECT response header.
pub fn parse_connect_response(buf: &[u8]) -> Result<ConnectResponse, HttpError> {
    let Some(end) = find_header_end(buf) else {
        if buf.len() > MAX_HEADER_LEN {
            return Err(HttpError::HeaderTooLarge);
        }
        return Ok(ConnectResponse::NeedMore);
    };
    let head = &buf[..end];
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let status_line = std::str::from_utf8(&head[..line_end]).map_err(|_| HttpError::Malformed)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(HttpError::Malformed)?;
    if !version.starts_with("HTTP/") {
        return Err(HttpError::Malformed);
    }
    let status: u16 = parts
        .next()
        .ok_or(HttpError::Malformed)?
        .parse()
        .map_err(|_| HttpError::Malformed)?;
    let consumed = end + 4;
    if (200..300).contains(&status) {
        Ok(ConnectResponse::Success { consumed })
    } else {
        Ok(ConnectResponse::Failed { status, consumed })
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_without_auth() {
        let req = connect_request("example.com", 443, None);
        let text = String::from_utf8(req).unwrap();
        assert_eq!(
            text,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );
    }

    #[test]
    fn request_with_auth_and_ipv6() {
        let req = connect_request("2001:db8::1", 8443, Some(("user", "pass")));
        let text = String::from_utf8(req).unwrap();
        // base64("user:pass") == dXNlcjpwYXNz
        assert_eq!(
            text,
            "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
    }

    #[test]
    fn empty_credentials_omit_auth_header() {
        let req = connect_request("a.b", 80, Some(("", "")));
        let text = String::from_utf8(req).unwrap();
        assert!(!text.contains("Proxy-Authorization"));
    }

    #[test]
    fn response_need_more_then_success() {
        let full = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n";
        for split in 0..full.len() {
            assert_eq!(
                parse_connect_response(&full[..split]).unwrap(),
                ConnectResponse::NeedMore,
                "split at {split}"
            );
        }
        assert_eq!(
            parse_connect_response(full).unwrap(),
            ConnectResponse::Success {
                consumed: full.len()
            }
        );
    }

    #[test]
    fn response_failures() {
        let full = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        assert_eq!(
            parse_connect_response(full).unwrap(),
            ConnectResponse::Failed {
                status: 407,
                consumed: full.len()
            }
        );
    }

    #[test]
    fn malformed_and_oversized() {
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 OK\r\n\r\nx").unwrap(),
            ConnectResponse::Success { consumed: 19 }
        );
        assert_eq!(
            parse_connect_response(b"garbage\r\n\r\n"),
            Err(HttpError::Malformed)
        );
        let oversized = vec![b'a'; MAX_HEADER_LEN + 1];
        assert_eq!(
            parse_connect_response(&oversized),
            Err(HttpError::HeaderTooLarge)
        );
    }
}
