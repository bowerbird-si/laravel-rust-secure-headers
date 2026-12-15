use crate::SecureHeadersError;

pub(crate) fn invalid(header: &'static str, field: &'static str) -> SecureHeadersError {
    SecureHeadersError::InvalidHeaderValue { header, field }
}

pub(crate) fn header_text(
    header: &'static str,
    field: &'static str,
    value: &str,
) -> Result<(), SecureHeadersError> {
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(invalid(header, field));
    }
    Ok(())
}

pub(crate) fn key(header: &'static str, field: &'static str, value: &str) -> Result<(), SecureHeadersError> {
    let mut bytes = value.bytes();
    let valid_first = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte == b'*');
    let valid_rest = bytes.all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.' | b'*')
    });
    if !valid_first || !valid_rest {
        return Err(invalid(header, field));
    }
    Ok(())
}

pub(crate) fn quoted(
    header: &'static str,
    field: &'static str,
    value: &str,
) -> Result<(), SecureHeadersError> {
    header_text(header, field, value)?;
    if value.contains(['"', '\\']) {
        return Err(invalid(header, field));
    }
    Ok(())
}

pub(crate) fn no_spaces(
    header: &'static str,
    field: &'static str,
    value: &str,
) -> Result<(), SecureHeadersError> {
    if value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(invalid(header, field));
    }
    Ok(())
}

pub(crate) fn base64(value: &str) -> bool {
    let unpadded = value.trim_end_matches('=');
    let padding = value.len() - unpadded.len();
    let remainder = unpadded.len() % 4;
    let Some(last) = unpadded.bytes().last() else {
        return false;
    };

    let last_value = match last {
        b'A'..=b'Z' => last - b'A',
        b'a'..=b'z' => last - b'a' + 26,
        b'0'..=b'9' => last - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return false,
    };

    unpadded
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        && match remainder {
            0 => padding == 0,
            2 => matches!(padding, 0 | 2) && last_value & 0x0f == 0,
            3 => matches!(padding, 0 | 1) && last_value & 0x03 == 0,
            _ => false,
        }
}

// Keep the original URL bytes. WHATWG parsing alone accepts some hosts PHP rejects
// and rejects numeric host names PHP accepts.
pub(crate) fn valid_url(value: &str) -> bool {
    if !value.is_ascii() || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return false;
    }

    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    if matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        let Some(authority) = rest
            .strip_prefix("//")
            .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or_default())
        else {
            return false;
        };

        let host_port = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) if valid_userinfo(userinfo) => host_port,
            Some(_) => return false,
            None => authority,
        };
        let (host, port) = if host_port.starts_with('[') {
            let Some((host, port)) = host_port.split_once(']') else {
                return false;
            };
            if host[1..].parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            (host, port)
        } else {
            let host = host_port.split(':').next().unwrap_or_default();
            let domain = host.strip_suffix('.').unwrap_or(host);
            if domain.len() > 253
                || !domain.split('.').all(|label| {
                    label.len() <= 63
                        && label.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                        && label.ends_with(|ch: char| ch.is_ascii_alphanumeric())
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            {
                return false;
            }
            (host, &host_port[host.len()..])
        };
        return !host.is_empty() && valid_port(port);
    }

    if ["file", "mailto", "news"]
        .iter()
        .any(|name| scheme.eq_ignore_ascii_case(name))
    {
        return !rest.is_empty() && url::Url::parse(value).is_ok();
    }

    rest.strip_prefix("//").is_some_and(|authority| {
        !authority.starts_with('/') && url::Url::parse(value).is_ok_and(|url| url.has_host())
    })
}

fn valid_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let Some(port) = port.strip_prefix(':') else {
        return false;
    };
    port.is_empty()
        || (port.len() <= 5
            && port
                .parse::<i32>()
                .is_ok_and(|value| (0..=65535).contains(&value)))
}

fn valid_userinfo(value: &str) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:".contains(&byte) {
            return false;
        }
    }
    true
}
