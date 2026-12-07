use crate::{config::Config, AppState, Failure, Profile};
use axum::body::Bytes;
use roxmltree::{Document, ParsingOptions};
use std::{io::ErrorKind, path::Path, sync::Arc};
use tokio::{io::AsyncWriteExt, sync::OwnedSemaphorePermit};

const CAS_NS: &str = "http://www.yale.edu/tp/cas";

pub(crate) fn check_ticket(config: &Config, ticket: &str) -> Result<(), Failure> {
    if !ticket.starts_with("ST-") || ticket.len() > config.max_ticket_bytes {
        return Err(Failure::bad("invalid_cas_ticket"));
    }
    Ok(())
}

pub(crate) async fn validate_ticket(state: &Arc<AppState>, ticket: &str, permit: OwnedSemaphorePermit) -> Result<Bytes, Failure> {
    let mut response = state
        .http
        .get(state.validate_url.clone())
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
    let mut data = Vec::with_capacity(hint as usize);
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::unavailable())? {
        if chunk.len() > state.config.max_xml_bytes - data.len() {
            return Err(Failure::invalid_xml());
        }
        data.extend_from_slice(&chunk);
    }
    let (data, profile, _permit) = if data.len() >= state.config.xml_blocking_threshold_bytes {
        let worker = Arc::clone(state);
        tokio::task::spawn_blocking(move || {
            let profile = parse_validation(&data, &worker.config)?;
            Ok::<_, Failure>((data, profile, permit))
        }).await.map_err(|_| Failure::unavailable())??
    } else {
        let profile = parse_validation(&data, &state.config)?;
        (data, profile, permit)
    };
    let serialized = serde_json::to_vec(&profile).map_err(|_| Failure::unavailable())?;
    if serialized.len() > state.config.max_profile_bytes {
        return Err(Failure::invalid_xml());
    }
    if state.config.capture_cas_user.as_deref() == Some(profile.id.as_str()) {
        if let Some(dir) = &state.config.capture_directory {
            capture_once(dir, &data).await?;
        }
    }
    Ok(Bytes::from(serialized))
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
        ParsingOptions { allow_dtd: false, nodes_limit: config.max_xml_nodes, ..Default::default() },
    )
    .map_err(|_| Failure::invalid_xml())?;
    let root = doc.root_element();
    if !root.has_tag_name((CAS_NS, "serviceResponse")) {
        return Err(Failure::invalid_xml());
    }
    let success = root.children().find(|n| n.has_tag_name((CAS_NS, "authenticationSuccess")));
    let Some(success) = success else {
        let code = root.children()
            .find(|n| n.has_tag_name((CAS_NS, "authenticationFailure")))
            .and_then(|n| n.attribute("code"));
        return Err(Failure::bad(match code {
            Some("INVALID_TICKET") => "cas_INVALID_TICKET",
            Some("INVALID_SERVICE") => "cas_INVALID_SERVICE",
            Some("INVALID_REQUEST") => "cas_INVALID_REQUEST",
            Some("UNAUTHORIZED_SERVICE") => "cas_UNAUTHORIZED_SERVICE",
            Some("INVALID_PROXY_CALLBACK") => "cas_INVALID_PROXY_CALLBACK",
            _ => "cas_REJECTED",
        }));
    };
    let uid = success.children()
        .find(|n| n.has_tag_name((CAS_NS, "user")))
        .and_then(|n| n.text())
        .unwrap_or("")
        .trim();
    if uid.is_empty() {
        return Err(Failure::new("cas_missing_user", axum::http::StatusCode::BAD_GATEWAY));
    }

    let (mut user_name, mut nick_name, mut cn, mut email, mut affiliation) = ("", "", "", "", "");
    if let Some(attrs) = success.children().find(|n| n.has_tag_name((CAS_NS, "attributes"))) {
        for node in attrs.children().filter(|n| n.is_element()) {
            let text = node.text().unwrap_or("");
            match node.tag_name().name() {
                "userName" => user_name = text,
                "nickName" => nick_name = text,
                "cn" => cn = text,
                "email" => email = text,
                "memberOf" => affiliation = text,
                _ => {}
            }
        }
    }
    let display = [user_name, nick_name, cn, uid]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or(uid);
    if uid.len() * 2 + display.len() + email.len() + affiliation.len() > config.max_profile_bytes {
        return Err(Failure::invalid_xml());
    }
    Ok(Profile {
        id: uid.to_owned(),
        username: uid.to_owned(),
        display_name: display.to_owned(),
        email: email.to_owned(),
        affiliation: affiliation.to_owned(),
        email_verified: false,
    })
}

async fn capture_once(dir: &Path, data: &[u8]) -> Result<(), Failure> {
    let target = dir.join("last-cas-response.xml");
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    #[cfg(not(unix))]
    return Err(Failure::unavailable());
    #[cfg(unix)]
    match options.open(target).await {
        Ok(mut file) => {
            file.write_all(data).await.map_err(|_| Failure::unavailable())?;
            file.flush().await.map_err(|_| Failure::unavailable())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(Failure::unavailable()),
    }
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
    fn maps_cas_failure() {
        let xml = br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationFailure code="INVALID_TICKET">Rejected</authenticationFailure></serviceResponse>"#;
        assert_eq!(parse_validation(xml, &config()).unwrap_err().code, "cas_INVALID_TICKET");
        let unknown = br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationFailure code="UNKNOWN">Rejected</authenticationFailure></serviceResponse>"#;
        assert_eq!(parse_validation(unknown, &config()).unwrap_err().code, "cas_REJECTED");
        let missing = br#"<serviceResponse xmlns="http://www.yale.edu/tp/cas"><authenticationSuccess/></serviceResponse>"#;
        assert_eq!(parse_validation(missing, &config()).unwrap_err().code, "cas_missing_user");
    }
}
