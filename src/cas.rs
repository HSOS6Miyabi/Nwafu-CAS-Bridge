use crate::{config::Config, AppState, Failure, Profile};
use axum::body::Bytes;
use roxmltree::{Document, Node, ParsingOptions};
use std::{borrow::Cow, io, path::Path, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;

const CAS_NS: &str = "http://www.yale.edu/tp/cas";

struct BoundedBuffer {
    data: Vec<u8>,
    limit: usize,
}

impl BoundedBuffer {
    fn new(limit: usize, hint: usize) -> Result<Self, Failure> {
        let mut data = Vec::new();
        data.try_reserve_exact(hint.min(limit)).map_err(|_| Failure::unavailable())?;
        Ok(Self { data, limit })
    }

    fn append(&mut self, chunk: &[u8]) -> Result<(), Failure> {
        let required = self.data.len().checked_add(chunk.len())
            .filter(|length| *length <= self.limit).ok_or_else(Failure::invalid_xml)?;
        if required > self.data.capacity() {
            let target = required.max(self.data.capacity().saturating_mul(2)).max(256).min(self.limit);
            self.data.try_reserve_exact(target - self.data.len()).map_err(|_| Failure::unavailable())?;
        }
        self.data.extend_from_slice(chunk);
        Ok(())
    }

    fn into_vec(self) -> Vec<u8> { self.data }
}

impl io::Write for BoundedBuffer {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.append(chunk).map_err(|_| io::Error::other("CAS profile exceeds output budget"))?;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn serialize_profile(profile: &Profile, limit: usize) -> Result<Bytes, Failure> {
    let mut output = BoundedBuffer::new(limit, 256)?;
    serde_json::to_writer(&mut output, profile).map_err(|_| Failure::invalid_xml())?;
    Ok(Bytes::from(output.into_vec().into_boxed_slice()))
}

pub(crate) fn check_ticket(config: &Config, ticket: &str) -> Result<(), Failure> {
    if !ticket.starts_with("ST-") || ticket.len() <= 3 || ticket.len() > config.max_ticket_bytes
        || !ticket.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(Failure::bad("invalid_cas_ticket"));
    }
    Ok(())
}

pub(crate) async fn validate_ticket(
    state: &Arc<AppState>, ticket: &str, service: Option<&str>, permit: OwnedSemaphorePermit,
) -> Result<Bytes, Failure> {
    let validation_url = match service {
        Some(service) => {
            let mut url = state.validate_url.clone();
            url.query_pairs_mut().append_pair("service", service);
            url
        }
        None => state.static_validate_url.clone(),
    };
    let mut response = state
        .http
        .get(validation_url)
        .query(&[("ticket", ticket)])
        .send()
        .await
        .map_err(|_| Failure::unavailable())?;
    if !response.status().is_success() {
        return Err(Failure::unavailable());
    }
    let hint = response.content_length().unwrap_or(0);
    if hint > state.config.max_xml_bytes as u64 {
        return Err(Failure::invalid_xml());
    }
    let mut buffer = BoundedBuffer::new(state.config.max_xml_bytes, (hint as usize).min(16 * 1024))?;
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::unavailable())? {
        buffer.append(&chunk)?;
    }
    let data = buffer.into_vec();
    let (data, profile, permit) = if data.len() >= state.config.xml_blocking_threshold_bytes {
        let worker = Arc::clone(state);
        tokio::task::spawn_blocking(move || {
            let profile = parse_validation(&data, &worker.config)?;
            Ok::<_, Failure>((data, profile, permit))
        }).await.map_err(|_| Failure::unavailable())??
    } else {
        let profile = parse_validation(&data, &state.config)?;
        (data, profile, permit)
    };
    let serialized = serialize_profile(&profile, state.config.max_profile_bytes)?;
    if state.config.capture_cas_user.as_deref() == Some(profile.id.as_str()) {
        if let Some(dir) = &state.config.capture_directory {
            let dir = dir.clone();
            let capture = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                capture_once(&dir, &data)
            }).await;
            if !matches!(capture, Ok(Ok(()))) {
                eprintln!("CAS diagnostic capture failed");
            }
        }
    }
    Ok(serialized)
}

fn simple_text<'a, 'input: 'a>(node: Node<'a, 'input>) -> Option<Cow<'a, str>> {
    let mut value = Cow::Borrowed("");
    for child in node.children() {
        if child.is_element() {
            return None;
        }
        if child.is_text() {
            let text = child.text().unwrap_or_default();
            if value.is_empty() {
                value = Cow::Borrowed(text);
            } else {
                value.to_mut().push_str(text);
            }
        }
    }
    Some(value)
}

pub(crate) fn parse_validation(data: &[u8], config: &Config) -> Result<Profile, Failure> {
    if data.len() > config.max_xml_bytes {
        return Err(Failure::invalid_xml());
    }
    let xml = std::str::from_utf8(data).map_err(|_| Failure::invalid_xml())?;
    // Reject even an empty DTD; the XML parser also disables DTD processing.
    for (offset, _) in xml.match_indices('<') {
        let tail = &data[offset..];
        if tail.get(..9).is_some_and(|p| p.eq_ignore_ascii_case(b"<!DOCTYPE"))
            || tail.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"<!ENTITY"))
        {
            return Err(Failure::invalid_xml());
        }
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions { allow_dtd: false, nodes_limit: config.max_xml_nodes },
    )
    .map_err(|_| Failure::invalid_xml())?;
    let root = doc.root_element();
    if !root.has_tag_name((CAS_NS, "serviceResponse")) {
        return Err(Failure::invalid_xml());
    }
    let mut outcomes = root.children().filter(|node| {
        node.has_tag_name((CAS_NS, "authenticationSuccess"))
            || node.has_tag_name((CAS_NS, "authenticationFailure"))
    });
    let success = outcomes.next().ok_or_else(Failure::invalid_xml)?;
    if outcomes.next().is_some() {
        return Err(Failure::invalid_xml());
    }
    if success.has_tag_name((CAS_NS, "authenticationFailure")) {
        return Err(Failure::bad(match success.attribute("code") {
            Some("INVALID_TICKET") => "cas_INVALID_TICKET",
            Some("INVALID_SERVICE") => "cas_INVALID_SERVICE",
            Some("INVALID_REQUEST") => "cas_INVALID_REQUEST",
            Some("UNAUTHORIZED_SERVICE") => "cas_UNAUTHORIZED_SERVICE",
            Some("INVALID_PROXY_CALLBACK") => "cas_INVALID_PROXY_CALLBACK",
            _ => "cas_REJECTED",
        }));
    }
    let mut users = success.children().filter(|node| node.has_tag_name((CAS_NS, "user")));
    let user = users.next().ok_or_else(|| Failure::new("cas_missing_user", axum::http::StatusCode::BAD_GATEWAY))?;
    if users.next().is_some() {
        return Err(Failure::invalid_xml());
    }
    let uid_text = simple_text(user).ok_or_else(Failure::invalid_xml)?;
    let uid = uid_text.trim();
    if uid.is_empty() {
        return Err(Failure::new("cas_missing_user", axum::http::StatusCode::BAD_GATEWAY));
    }
    if uid.chars().any(char::is_control) {
        return Err(Failure::invalid_xml());
    }

    let mut user_name = Cow::Borrowed("");
    let mut nick_name = Cow::Borrowed("");
    let mut cn = Cow::Borrowed("");
    let mut email = Cow::Borrowed("");
    let mut affiliation = Cow::Borrowed("");
    let mut containers = success.children().filter(|node| node.has_tag_name((CAS_NS, "attributes")));
    if let Some(attrs) = containers.next() {
        if containers.next().is_some() {
            return Err(Failure::invalid_xml());
        }
        for node in attrs.children().filter(|node| node.is_element()) {
            let tag = node.tag_name();
            if tag.namespace().is_some_and(|namespace| namespace != CAS_NS) {
                continue;
            }
            let Some(value) = simple_text(node) else { continue };
            match tag.name() {
                "userName" => user_name = value,
                "nickName" => nick_name = value,
                "cn" => cn = value,
                "email" => email = value,
                "memberOf" => affiliation = value,
                _ => {}
            }
        }
    }
    let display = [user_name.as_ref(), nick_name.as_ref(), cn.as_ref(), uid]
        .into_iter()
        .find(|value| !value.is_empty())
        .unwrap_or(uid);
    if uid.len() * 2 + display.len() + email.len() + affiliation.len() > config.max_profile_bytes {
        return Err(Failure::invalid_xml());
    }
    Ok(Profile {
        id: uid.to_owned(),
        username: uid.to_owned(),
        display_name: display.to_owned(),
        email: email.into_owned(),
        affiliation: affiliation.into_owned(),
        email_verified: false,
    })
}

#[cfg(unix)]
fn capture_once(dir: &Path, data: &[u8]) -> io::Result<()> {
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};

    let target = dir.join("last-cas-response.xml");
    match fs::symlink_metadata(&target) {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {},
        Err(error) => return Err(error),
    }
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| io::Error::other("randomness unavailable"))?;
    let temp = dir.join(format!(".cas-response-{}.tmp", hex::encode(nonce)));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
    let written = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);
    let result = written.and_then(|_| match fs::hard_link(&temp, &target) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    });
    let cleanup = fs::remove_file(&temp);
    result.and(cleanup)
}

#[cfg(not(unix))]
fn capture_once(_dir: &Path, _data: &[u8]) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "diagnostic capture requires Unix"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::from_value(serde_json::from_str(include_str!("../config.example.json")).unwrap()).unwrap()
    }

    #[test]
    fn namespace_and_attributes() {
        let xml = br#"<x:serviceResponse xmlns:x="http://www.yale.edu/tp/cas"><x:authenticationSuccess><x:user>  123  </x:user><x:attributes><x:nickName>Nick</x:nickName><x:userName>A &amp; B</x:userName><x:email>a@example.org</x:email><x:memberOf>staff</x:memberOf></x:attributes></x:authenticationSuccess></x:serviceResponse>"#;
        let p = parse_validation(xml, &config()).unwrap();
        assert_eq!(p.id, "123");
        assert_eq!(p.display_name, "A & B");
        assert_eq!(p.email, "a@example.org");
        assert_eq!(p.affiliation, "staff");
        assert!(!p.email_verified);
    }

    #[test]
    fn rejects_invalid_responses() {
        for xml in [
            b"<!DOCTYPE x><x/>".as_slice(),
            b"<broken",
            b"<serviceResponse/>",
            b"<!DOCTYPE x [<!ENTITY a SYSTEM 'file:///etc/passwd'>]><x>&a;</x>",
        ] {
            assert_eq!(parse_validation(xml, &config()).unwrap_err().code, "invalid_cas_response");
        }
        assert!(parse_validation(&vec![b'x'; config().max_xml_bytes + 1], &config()).is_err());
    }

    #[test]
    fn output_budget_includes_json_escape_expansion() {
        let profile = Profile {
            id: "1".into(), username: "1".into(), display_name: "\\\"".repeat(256),
            email: String::new(), affiliation: String::new(), email_verified: false,
        };
        let expected = serde_json::to_vec(&profile).unwrap();
        assert_eq!(serialize_profile(&profile, expected.len()).unwrap().as_ref(), expected.as_slice());
        assert_eq!(serialize_profile(&profile, expected.len() - 1).unwrap_err().code, "invalid_cas_response");
        let mut buffer = BoundedBuffer::new(257, 1).unwrap();
        buffer.append(&[b'a'; 256]).unwrap();
        buffer.append(b"b").unwrap();
        assert!(buffer.data.capacity() <= 257);
        assert!(buffer.append(b"c").is_err());
    }

    #[test]
    fn rejects_ambiguous_identity_and_outcome() {
        for xml in [
            br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationSuccess><user>123</user><user>456</user></authenticationSuccess></serviceResponse>"#.as_slice(),
            br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationSuccess><user>12<nested/>3</user></authenticationSuccess></serviceResponse>"#,
            br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationSuccess><user>123</user></authenticationSuccess><authenticationFailure code="INVALID_TICKET"/></serviceResponse>"#,
            br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationSuccess><user>123</user><attributes/><attributes/></authenticationSuccess></serviceResponse>"#,
        ] {
            assert_eq!(parse_validation(xml, &config()).unwrap_err().code, "invalid_cas_response");
        }
    }

    #[test]
    fn joins_text_and_ignores_foreign_attributes() {
        let xml = br#"<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas" xmlns:other="urn:other"><cas:authenticationSuccess><cas:user>12<!-- comment -->3</cas:user><cas:attributes><cas:userName>A<![CDATA[B]]>C</cas:userName><other:userName>Wrong</other:userName><email>user@example.invalid</email></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>"#;
        let profile = parse_validation(xml, &config()).unwrap();
        assert_eq!(profile.id, "123");
        assert_eq!(profile.display_name, "ABC");
        assert_eq!(profile.email, "user@example.invalid");
    }

    #[cfg(unix)]
    #[test]
    fn capture_is_private_and_never_overwritten() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("cas-bridge-test-{}", hex::encode(nonce)));
        fs::create_dir(&dir).unwrap();
        capture_once(&dir, b"first").unwrap();
        capture_once(&dir, b"second").unwrap();
        let target = dir.join("last-cas-response.xml");
        assert_eq!(fs::read(&target).unwrap(), b"first");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn maps_cas_failure() {
        let xml = br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationFailure code="INVALID_TICKET">Rejected</authenticationFailure></serviceResponse>"#;
        assert_eq!(parse_validation(xml, &config()).unwrap_err().code, "cas_INVALID_TICKET");
        let unknown = br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationFailure code="UNKNOWN">Rejected</authenticationFailure></serviceResponse>"#;
        assert_eq!(parse_validation(unknown, &config()).unwrap_err().code, "cas_REJECTED");
        let missing = br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationSuccess/></serviceResponse>"#;
        assert_eq!(parse_validation(missing, &config()).unwrap_err().code, "cas_missing_user");
    }
}
