//! Nada codes use eight independent indices from the BIP-39 English list
//! (https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
//! They are not wallet mnemonics. The bearer is the 88 bits in lowercase hex.
use crate::Error;
use aws_lc_rs::{
    digest::{digest, SHA256},
    rand::fill,
};
use bip39::Language;
use http::{header::AUTHORIZATION, HeaderMap, HeaderValue};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;

type Verifiers = HashSet<[u8; 32]>;

fn generate() -> Result<(String, String), Error> {
    let word_list = Language::English.word_list();
    let mut random = [0; 11];
    fill(&mut random).map_err(|_| "could not generate a random access code")?;
    let mut bits = [0; 16];
    bits[5..].copy_from_slice(&random);
    let bits = u128::from_be_bytes(bits);
    let words = (0..8)
        .rev()
        .map(|i| word_list[((bits >> (11 * i)) & 2047) as usize])
        .collect::<Vec<_>>();
    Ok((words.join(" "), hex::encode(random)))
}

pub fn issue(path: &Path) -> Result<(), Error> {
    let (phrase, token) = generate()?;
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
    eprintln!("{verifier}");
    eprintln!("Authorization: Bearer {token}");
    println!("{phrase}");
    Ok(())
}

pub fn authorization(phrase: &str) -> Result<HeaderValue, &'static str> {
    let word_list = Language::English.word_list();
    let mut words = phrase.split_whitespace();
    let mut bits = 0u128;
    for _ in 0..8 {
        let word = words
            .next()
            .ok_or("expected eight words")?
            .to_ascii_lowercase();
        let index = word_list
            .binary_search(&word.as_str())
            .map_err(|_| "unknown access code word")?;
        bits = (bits << 11) | index as u128;
    }
    if words.next().is_some() {
        return Err("expected eight words");
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {bits:022x}")).unwrap();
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
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let Some((scheme, token)) = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
        else {
            return false;
        };
        values.next().is_none()
            && scheme.eq_ignore_ascii_case("Bearer")
            && token.len() == 22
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
    fn encodes_eight_word_indices_as_a_fixed_width_bearer_token() {
        let word_list = Language::English.word_list();
        assert_eq!(word_list.len(), 2048);
        assert!(word_list.windows(2).all(|pair| pair[0] < pair[1]));
        let value =
            authorization(" Abandon  ability able\nabout ABOVE absent absorb zoo ").unwrap();
        assert_eq!(value, "Bearer 00000401003008014037ff");
        assert!(value.is_sensitive());
        for invalid in [
            "",
            "abandon",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo",
            "zoo zoo zoo zoo zoo zoo zoo ???",
        ] {
            assert!(authorization(invalid).is_err());
        }
    }

    #[test]
    fn only_a_single_registered_bearer_can_open_a_tunnel() {
        let (code, token) = generate().unwrap();
        let hash = hex::encode(digest(&SHA256, token.as_bytes()));
        let (tx, rx) = watch::channel(parse(&format!("# user\n\n{hash}\n")).unwrap());
        let db = TokenDb(rx);
        let mut headers = HeaderMap::new();
        assert!(!db.authorizes(&headers));
        headers.insert(
            AUTHORIZATION,
            authorization(&generate().unwrap().0).unwrap(),
        );
        assert!(!db.authorizes(&headers));
        headers.insert(AUTHORIZATION, authorization(&code).unwrap());
        assert!(db.authorizes(&headers));
        headers.append(AUTHORIZATION, authorization(&code).unwrap());
        assert!(!db.authorizes(&headers));
        headers.insert(AUTHORIZATION, authorization(&code).unwrap());
        tx.send_replace(parse("").unwrap());
        assert!(!db.authorizes(&headers));
        assert!(parse(&format!("{hash}\n{code}")).is_err());
    }
}
