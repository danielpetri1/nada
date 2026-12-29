use crate::Error;
use aws_lc_rs::{
    digest::{digest, SHA256},
    rand::fill,
};
use http::{
    header::{AUTHORIZATION, PROXY_AUTHORIZATION},
    HeaderMap, HeaderValue,
};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;

type Verifiers = HashSet<[u8; 32]>;

fn generate() -> Result<String, Error> {
    let mut random = [0; 32];
    fill(&mut random).map_err(|_| "could not generate a token")?;
    Ok(hex::encode(random))
}

pub fn issue(path: &Path) -> Result<(), Error> {
    let token = generate()?;
    let verifier = hex::encode(digest(&SHA256, token.as_bytes()));
    if !path.as_os_str().is_empty() {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).read(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path)?;
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        parse(&contents)?;
        let separator = if contents.is_empty() || contents.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        file.write_all(format!("{separator}{verifier}\n").as_bytes())?;
    }
    println!("{token}");
    Ok(())
}

// RFC 6750 section 2.1. Padding is only valid at the end.
fn valid_token(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

fn bearer(header: &str) -> Option<&str> {
    let (scheme, token) = header.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("Bearer")
        .then(|| token.trim_start_matches(' '))
}

pub fn authorization(input: &str) -> Result<HeaderValue, &'static str> {
    let input = input.trim_start_matches([' ', '\t']);
    let token = bearer(input).unwrap_or(input).trim_end_matches([' ', '\t']);
    if !valid_token(token) {
        return Err("expected a bearer token");
    }
    let mut value =
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "invalid header")?;
    value.set_sensitive(true);
    Ok(value)
}

fn parse(contents: &str) -> Result<Verifiers, Error> {
    let mut entries = HashSet::new();
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut hash = [0; 32];
        hex::decode_to_slice(line, &mut hash)
            .map_err(|_| format!("invalid token hash on line {}", index + 1))?;
        entries.insert(hash);
    }
    Ok(entries)
}

pub struct TokenDb(watch::Receiver<Verifiers>);

impl TokenDb {
    async fn read(path: &Path) -> Result<Verifiers, Error> {
        parse(&tokio::fs::read_to_string(path).await?)
    }

    pub async fn open(path: PathBuf) -> Result<Self, Error> {
        let entries = Self::read(&path)
            .await
            .map_err(|err| format!("{}: {err}", path.display()))?;
        let (tx, rx) = watch::channel(entries);
        // Keep file I/O off the request path. An unreadable database denies new tunnels.
        tokio::spawn(async move {
            let mut failed = false;
            while !tx.is_closed() {
                tokio::time::sleep(Duration::from_secs(2)).await;
                match Self::read(&path).await {
                    Ok(entries) => {
                        if failed {
                            tracing::info!("Token file restored");
                        }
                        failed = false;
                        tx.send_replace(entries);
                    }
                    Err(error) if !failed => {
                        tx.send_replace(HashSet::new());
                        tracing::error!(%error, path = %path.display(), "Cannot read token file. Rejecting new tunnels");
                        failed = true;
                    }
                    Err(_) => {}
                }
            }
        });
        Ok(Self(rx))
    }

    pub fn authorizes(&self, headers: &HeaderMap) -> bool {
        // Accept either convention, but reject ambiguous or repeated credentials.
        let mut values = headers
            .get_all(AUTHORIZATION)
            .iter()
            .chain(headers.get_all(PROXY_AUTHORIZATION).iter());
        let Some(token) = values.next().and_then(|v| v.to_str().ok()).and_then(bearer) else {
            return false;
        };
        values.next().is_none()
            && valid_token(token)
            && self
                .0
                .borrow()
                .contains(digest(&SHA256, token.as_bytes()).as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_raw_or_prefixed_tokens_and_rejects_malformed_input() {
        let generated = generate().unwrap();
        assert_eq!(generated.len(), 64);
        assert!(authorization(&generated).is_ok());
        for input in ["Ab.0-_~+/==", "bEaReR  Ab.0-_~+/=="] {
            let value = authorization(input).unwrap();
            assert_eq!(value, "Bearer Ab.0-_~+/==");
            assert!(value.is_sensitive());
        }
        for invalid in [
            "",
            " ",
            "Bearer ",
            "==",
            "a=b",
            "a b",
            "a\r\nX: b",
            "ü",
            "Basic abc",
        ] {
            assert!(authorization(invalid).is_err());
        }
    }

    #[test]
    fn only_a_single_registered_bearer_can_open_a_tunnel() {
        for token in [
            "Ext.ABC-012_~+/==",
            "00000401003008014037ff",
            &generate().unwrap(),
        ] {
            let hash = hex::encode(digest(&SHA256, token.as_bytes()));
            let (tx, rx) = watch::channel(parse(&format!("# user\n\n{hash}\n")).unwrap());
            let db = TokenDb(rx);
            let mut headers = HeaderMap::new();
            assert!(!db.authorizes(&headers));
            headers.insert(AUTHORIZATION, authorization("wrong").unwrap());
            assert!(!db.authorizes(&headers));
            headers.insert(AUTHORIZATION, token.parse().unwrap());
            assert!(!db.authorizes(&headers));
            headers.insert(AUTHORIZATION, authorization(token).unwrap());
            assert!(db.authorizes(&headers));
            headers.append(AUTHORIZATION, authorization(token).unwrap());
            assert!(!db.authorizes(&headers));
            headers.insert(PROXY_AUTHORIZATION, authorization(token).unwrap());
            headers.insert(AUTHORIZATION, authorization(token).unwrap());
            assert!(!db.authorizes(&headers));
            headers.remove(AUTHORIZATION);
            assert!(db.authorizes(&headers));
            tx.send_replace(parse("").unwrap());
            assert!(!db.authorizes(&headers));
            assert!(parse(&format!("{hash}\ninvalid")).is_err());
        }
    }
}
