//! Vault v1 and the optional read-only plaintext keyfile.
use crate::config::{self, Directory};
use crate::platform::atomic::{atomic_write_file_pinned, PublishMode};
use crate::types::*;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

type Secrets = BTreeMap<String, Zeroizing<String>>;
const PRIMARY: &str = "secrets.enc";
const BACKUP: &str = "secrets.enc.bak";
const KEYFILE: &str = "keys.json";
const MAGIC: &[u8; 12] = b"PKTVAULT\x01\x01\x01\0";
const HEADER: usize = 48;
const OVERHEAD: usize = HEADER + 16;

#[derive(PartialEq, Eq)]
struct Frame {
    id: FileIdentity,
    sealed: Vec<u8>,
}

fn check_header(header: &[u8], size: u64) -> Result<usize> {
    if header.len() != HEADER
        || &header[..12] != MAGIC
        || header[12..16] != VAULT_ITERATIONS.to_le_bytes()
    {
        return Err(PocketError::VaultFormat);
    }
    let n = u32::from_le_bytes(header[44..48].try_into().unwrap()) as usize;
    if !(2..=MAX_VAULT_PLAINTEXT_BYTES).contains(&n)
        || n.checked_add(OVERHEAD).map(|len| len as u64) != Some(size)
    {
        return Err(PocketError::VaultFormat);
    }
    Ok(n)
}

fn read_error(e: io::Error) -> PocketError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        PocketError::VaultFormat
    } else {
        e.into()
    }
}

fn read_frame(path: &Path) -> Result<Option<Frame>> {
    let Some((mut file, id)) = config::open_regular(path)? else {
        return Ok(None);
    };
    let mut header = [0; HEADER];
    file.read_exact(&mut header).map_err(read_error)?;
    let n = check_header(&header, file.metadata()?.len())?;
    let mut sealed = vec![0; OVERHEAD + n];
    sealed[..HEADER].copy_from_slice(&header);
    file.read_exact(&mut sealed[HEADER..]).map_err(read_error)?;
    if file.read(&mut [0])? != 0 {
        return Err(PocketError::VaultFormat);
    }
    Ok(Some(Frame { id, sealed }))
}

fn validate_key(key: &str) -> Result<()> {
    if !(1..=8192).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PocketError::VaultFormat);
    }
    Ok(())
}

fn read_keyfile(path: &Path) -> Result<Option<Secrets>> {
    use serde::de::{Deserializer, Error, MapAccess, Visitor};

    // Parse directly into the zeroizing map. A plain BTreeMap deserializer
    // would silently replace duplicate profiles before validation.
    struct Profiles;
    impl<'de> Visitor<'de> for Profiles {
        type Value = Secrets;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a profile-to-key object")
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Secrets, A::Error> {
            let mut entries = Secrets::new();
            while let Some(id) = map.next_key::<String>()? {
                validate_key(&id).map_err(A::Error::custom)?;
                if entries.len() >= 64 || !valid_local_name(&id) || entries.contains_key(&id) {
                    return Err(A::Error::custom("invalid keyfile profile"));
                }
                let key = Zeroizing::new(map.next_value::<String>()?);
                validate_key(&key).map_err(A::Error::custom)?;
                entries.insert(id, key);
            }
            Ok(entries)
        }
    }

    let Some((mut file, _)) = config::open_regular(path)? else {
        return Ok(None);
    };
    let len = file.metadata()?.len();
    if len > MAX_VAULT_PLAINTEXT_BYTES as u64 {
        return Err(PocketError::VaultFormat);
    }
    let mut bytes = Zeroizing::new(vec![0; len as usize]);
    file.read_exact(&mut bytes).map_err(read_error)?;
    if file.metadata()?.len() != len {
        return Err(PocketError::VaultFormat);
    }
    let mut json = serde_json::Deserializer::from_slice(&bytes);
    let entries = json
        .deserialize_map(Profiles)
        .map_err(|_| PocketError::VaultFormat)?;
    json.end().map_err(|_| PocketError::VaultFormat)?;
    Ok((!entries.is_empty()).then_some(entries))
}

fn encode(entries: &Secrets) -> Result<Zeroizing<Vec<u8>>> {
    let n = vault_plaintext_len(entries.iter().map(|(id, key)| (id.as_str(), key.len())))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(n + 16));
    plain.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (id, key) in entries {
        validate_key(key)?;
        plain.push(id.len() as u8);
        plain.extend_from_slice(id.as_bytes());
        plain.extend_from_slice(&(key.len() as u16).to_le_bytes());
        plain.extend_from_slice(key.as_bytes());
    }
    debug_assert_eq!(plain.len(), n);
    Ok(plain)
}

fn decode(mut bytes: &[u8]) -> Result<Secrets> {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
        let (part, rest) = bytes
            .split_at_checked(len)
            .ok_or(PocketError::VaultFormat)?;
        *bytes = rest;
        Ok(part)
    }
    fn number(bytes: &mut &[u8]) -> Result<usize> {
        Ok(u16::from_le_bytes(take(bytes, 2)?.try_into().unwrap()).into())
    }
    fn string(bytes: &[u8]) -> Result<&str> {
        std::str::from_utf8(bytes).map_err(|_| PocketError::VaultFormat)
    }
    if bytes.len() > MAX_VAULT_PLAINTEXT_BYTES {
        return Err(PocketError::VaultFormat);
    }
    let count = number(&mut bytes)?;
    if count > 64 {
        return Err(PocketError::VaultFormat);
    }
    let mut entries = Secrets::new();
    for _ in 0..count {
        let len = take(&mut bytes, 1)?[0] as usize;
        let id = string(take(&mut bytes, len)?)?;
        let len = number(&mut bytes)?;
        vault_plaintext_len([(id, len)])?;
        if entries
            .last_key_value()
            .is_some_and(|(last, _)| last.as_str() >= id)
        {
            return Err(PocketError::VaultFormat);
        }
        let key = string(take(&mut bytes, len)?)?;
        validate_key(key)?;
        entries.insert(id.to_owned(), Zeroizing::new(key.to_owned()));
    }
    if !bytes.is_empty() {
        return Err(PocketError::VaultFormat);
    }
    Ok(entries)
}

fn cipher(passphrase: &str, header: &[u8]) -> Result<(ChaCha20Poly1305, Nonce)> {
    let rounds = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let key = vault_key_v1(passphrase, header[16..32].try_into().unwrap(), rounds)?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| PocketError::VaultFormat)?;
    drop(key);
    Ok((
        cipher,
        Nonce::from(<[u8; 12]>::try_from(&header[32..44]).unwrap()),
    ))
}

fn seal(entries: &Secrets, passphrase: Zeroizing<String>) -> Result<Vec<u8>> {
    let mut plain = encode(entries)?;
    let mut header = [0; HEADER];
    header[..12].copy_from_slice(MAGIC);
    header[12..16].copy_from_slice(&VAULT_ITERATIONS.to_le_bytes());
    getrandom::fill(&mut header[16..44]).map_err(|_| PocketError::Io(io::Error::other("RNG")))?;
    header[44..48].copy_from_slice(&(plain.len() as u32).to_le_bytes());
    let (cipher, nonce) = cipher(&passphrase, &header)?;
    drop(passphrase);
    cipher
        .encrypt_in_place(&nonce, &header, &mut *plain)
        .map_err(|_| PocketError::VaultFormat)?;
    drop(cipher);
    let mut sealed = Vec::with_capacity(HEADER + plain.len());
    sealed.extend_from_slice(&header);
    sealed.extend_from_slice(&plain);
    Ok(sealed)
}

fn decrypt(frame: &Frame, passphrase: &str, trusted: bool) -> Result<Secrets> {
    let (header, ciphertext) = frame
        .sealed
        .split_at_checked(HEADER)
        .ok_or(PocketError::VaultFormat)?;
    let n = check_header(header, frame.sealed.len() as u64)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(n + 16));
    plain.extend_from_slice(ciphertext);
    let (cipher, nonce) = cipher(passphrase, header)?;
    cipher
        .decrypt_in_place(&nonce, header, &mut *plain)
        .map_err(|_| {
            if trusted {
                PocketError::WrongPassphrase
            } else {
                PocketError::VaultAuthentication
            }
        })?;
    drop(cipher);
    decode(&plain)
}

#[derive(PartialEq, Eq)]
enum Source {
    Missing,
    Keyfile,
    Encrypted,
}

fn open_source(dir: &Directory<'_>) -> Result<(Source, Option<Secrets>)> {
    let primary = dir.path().join(PRIMARY);
    if config::open_regular(&primary)?.is_some() {
        return Ok((Source::Encrypted, None));
    }
    let Some(entries) = read_keyfile(&dir.path().join(KEYFILE))? else {
        return Ok((Source::Missing, None));
    };
    dir.verify()?;
    // An encrypted vault created during the read also takes precedence.
    if config::open_regular(&primary)?.is_some() {
        return Ok((Source::Encrypted, None));
    }
    Ok((Source::Keyfile, Some(entries)))
}

pub struct Vault {
    rt: RuntimeContext,
    source: Source,
    // Retain only authenticated sealed bytes across lock, never a verifier.
    trusted: Option<Frame>,
    entries: Option<Secrets>,
}

impl Vault {
    pub fn open(runtime: &RuntimeContext) -> Result<Self> {
        let (source, entries) = match Directory::inspect(runtime, false)? {
            Some(dir) => open_source(&dir).inspect_err(|e| config::suspend(runtime, e))?,
            None => (Source::Missing, None),
        };
        Ok(Self {
            rt: runtime.clone(),
            source,
            trusted: None,
            entries,
        })
    }

    pub(crate) fn uses_keyfile(&self) -> bool {
        self.source == Source::Keyfile
    }

    pub fn status(&self) -> VaultStatus {
        VaultStatus {
            exists_on_disk: self.source == Source::Encrypted,
            unlocked: self.entries.is_some(),
            profiles: self
                .entries
                .iter()
                .flat_map(|map| map.keys().cloned())
                .collect(),
        }
    }

    fn current(&self) -> Result<Option<Frame>> {
        let frame = match Directory::inspect(&self.rt, false)? {
            Some(dir) => match read_frame(&dir.path().join(PRIMARY)) {
                Err(PocketError::VaultFormat) if self.trusted.is_some() => {
                    return Err(PocketError::VaultChanged)
                }
                other => other?,
            },
            None => None,
        };
        if (self.source == Source::Encrypted && frame.is_none())
            || (self.trusted.is_some() && frame != self.trusted)
        {
            return Err(PocketError::VaultChanged);
        }
        Ok(frame)
    }

    fn authenticated_generation(
        &self,
        passphrase: &str,
        create: bool,
    ) -> Result<(Option<Frame>, Secrets)> {
        self.prepare_generation(passphrase, create)
            .inspect_err(|e| config::suspend(&self.rt, e))
    }

    fn prepare_generation(
        &self,
        passphrase: &str,
        create: bool,
    ) -> Result<(Option<Frame>, Secrets)> {
        let previous = self.current()?;
        let entries = if let Some(frame) = &previous {
            // Only immutable authenticated RAM bytes can disambiguate an incorrect re-prompt.
            let result = decrypt(
                self.trusted.as_ref().unwrap_or(frame),
                passphrase,
                self.trusted.is_some(),
            );
            if self.current()? != previous {
                return Err(PocketError::VaultChanged);
            }
            result?
        } else if create {
            if config::metadata(&self.rt.paths.data_dir.join(BACKUP))?.is_some() {
                return Err(PocketError::VaultChanged);
            }
            Secrets::new()
        } else {
            return Err(PocketError::VaultLocked);
        };
        Ok((previous, entries))
    }

    pub fn unlock(&mut self, passphrase: Zeroizing<String>) -> Result<()> {
        let (frame, entries) = self.authenticated_generation(&passphrase, false)?;
        drop(passphrase);
        self.trusted = frame;
        self.source = Source::Encrypted;
        self.entries = Some(entries);
        Ok(())
    }

    pub fn lock(&mut self) {
        self.entries = None;
    }

    pub fn key(
        &self,
        route: &CredentialBinding,
        cfg: &ProviderConfig,
        confirmed: Option<&CredentialBinding>,
    ) -> Result<Zeroizing<String>> {
        self.key_from(route, cfg, confirmed, |name| std::env::var_os(name))
    }

    fn key_from(
        &self,
        route: &CredentialBinding,
        cfg: &ProviderConfig,
        confirmed: Option<&CredentialBinding>,
        env: impl FnOnce(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Zeroizing<String>> {
        if *route != CredentialBinding::for_route(&route.profile, cfg, route.proxy.as_deref()) {
            return Err(PocketError::Denied);
        }
        config::validate_url(&route.base_url, false).map_err(|_| PocketError::Denied)?;
        if let Some(proxy) = &route.proxy {
            config::validate_url(proxy, true).map_err(|_| PocketError::Denied)?;
        }
        route.authorize(confirmed)?;
        if !self.rt.paths.portable {
            let name = cfg.key_env.as_deref().unwrap_or_else(|| cfg.kind.key_env());
            if !matches!(name.as_bytes().first(), Some(b'A'..=b'Z' | b'_'))
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(PocketError::Config("invalid key environment name"));
            }
            if let Some(value) = env(name) {
                let value = Zeroizing::new(value.into_encoded_bytes());
                let text = std::str::from_utf8(&value).map_err(|_| PocketError::VaultFormat)?;
                validate_key(text)?;
                return Ok(Zeroizing::new(text.to_owned()));
            }
        }
        let entries = self.entries.as_ref().ok_or(PocketError::VaultLocked)?;
        // Another process may have created the primary since we loaded keys.json.
        if self.uses_keyfile() && self.current()?.is_some() {
            return Err(PocketError::VaultChanged);
        }
        entries
            .get(&route.profile)
            .cloned()
            .ok_or(PocketError::Config("missing vault profile"))
    }

    pub fn set(
        &mut self,
        profile: &str,
        key: Zeroizing<String>,
        passphrase: Zeroizing<String>,
    ) -> Result<PublicationOutcome> {
        self.writable()?;
        validate_key(&key)?;
        vault_plaintext_len([(profile, key.len())])?;
        let (previous, mut entries) = self.authenticated_generation(&passphrase, true)?;
        entries.insert(profile.to_owned(), key);
        self.publish(previous, entries, passphrase)
    }

    pub fn delete(
        &mut self,
        profile: &str,
        passphrase: Zeroizing<String>,
    ) -> Result<PublicationOutcome> {
        self.writable()?;
        vault_plaintext_len([(profile, 1)])?;
        let (previous, mut entries) = self.authenticated_generation(&passphrase, false)?;
        entries
            .remove(profile)
            .ok_or(PocketError::Config("missing vault profile"))?;
        self.publish(previous, entries, passphrase)
    }

    pub fn rotate(
        &mut self,
        current: Zeroizing<String>,
        new: Zeroizing<String>,
    ) -> Result<PublicationOutcome> {
        self.writable()?;
        let (previous, entries) = self.authenticated_generation(&current, false)?;
        drop(current);
        self.publish(previous, entries, new)
    }

    fn writable(&self) -> Result<()> {
        if self.rt.paths.storage == StorageMode::Ephemeral
            || !matches!(self.rt.persistence.state(), PersistenceState::Writable(_))
        {
            return Err(PocketError::ReadOnly);
        }
        Ok(())
    }

    fn publish(
        &mut self,
        previous: Option<Frame>,
        entries: Secrets,
        passphrase: Zeroizing<String>,
    ) -> Result<PublicationOutcome> {
        let sealed = seal(&entries, passphrase)?;
        let mode = match &previous {
            Some(frame) => PublishMode::WithBackup(&frame.sealed),
            None => PublishMode::CreateNew,
        };
        self.commit(sealed, entries, mode, |dir| {
            match read_frame(&dir.path().join(PRIMARY)) {
                Ok(frame) if frame == previous => {}
                Ok(_) | Err(PocketError::VaultFormat) => return Err(PocketError::VaultChanged),
                Err(e) => return Err(e),
            }
            let backup = config::open_regular(&dir.path().join(BACKUP))?;
            if previous.is_none() && backup.is_some() {
                return Err(PocketError::VaultChanged);
            }
            Ok(())
        })
    }

    /// Explicit rollback only. A bad primary is never promoted to the backup.
    /// After an uncertain commit the caller must first reopen the runtime.
    pub fn recover_backup(&mut self, passphrase: Zeroizing<String>) -> Result<PublicationOutcome> {
        self.writable()?;
        let dir = Directory::inspect(&self.rt, false)?.ok_or(PocketError::VaultFormat)?;
        let path = dir.path().join(PRIMARY);
        let backup = dir.path().join(BACKUP);
        // A malformed primary may have arbitrary trailing bytes. Hash those
        // too, without interpreting the frame or allocating its claimed size.
        let old = config::fingerprint(&path, usize::MAX - 1)
            .inspect_err(|e| config::suspend(&self.rt, e))?;
        let frame = read_frame(&backup)
            .inspect_err(|e| config::suspend(&self.rt, e))?
            .ok_or(PocketError::VaultFormat)?;
        let entries = decrypt(&frame, &passphrase, false)?;
        drop(passphrase);
        let mode = if old.is_some() {
            PublishMode::Replace
        } else {
            PublishMode::CreateNew
        };
        self.commit(frame.sealed.clone(), entries, mode, |_| {
            if config::fingerprint(&path, usize::MAX - 1)? != old
                || read_frame(&backup)?.as_ref() != Some(&frame)
            {
                return Err(PocketError::VaultChanged);
            }
            Ok(())
        })
    }

    fn commit(
        &mut self,
        sealed: Vec<u8>,
        entries: Secrets,
        mode: PublishMode<'_>,
        recheck: impl Fn(&Directory<'_>) -> Result<()>,
    ) -> Result<PublicationOutcome> {
        let mut committed = None;
        let mut published = false;
        let outcome = config::write_in(&self.rt, false, |dir| {
            let path = dir.path().join(PRIMARY);
            let outcome = atomic_write_file_pinned(
                &self.rt.persistence,
                &path,
                Some(dir.id()),
                mode,
                || {
                    dir.verify()?;
                    recheck(dir)
                },
                |out| Ok(out.write_all(&sealed)?),
            )?;
            if outcome == PublicationOutcome::Committed {
                published = true;
                dir.verify()?;
                committed = read_frame(&path)?;
                if committed
                    .as_ref()
                    .is_none_or(|frame| frame.sealed != sealed)
                {
                    return Err(PocketError::VaultChanged);
                }
            }
            Ok(outcome)
        })
        .map_err(|e| {
            if published {
                self.lock();
                self.trusted = None;
                self.source = Source::Encrypted;
                return PocketError::VaultVerification;
            }
            match e {
                PocketError::Conflict => PocketError::VaultChanged,
                other => other,
            }
        })?;
        if outcome == PublicationOutcome::Committed {
            self.trusted = committed;
            self.source = Source::Encrypted;
            if self.entries.is_some() {
                self.entries = Some(entries);
            }
        }
        Ok(outcome)
    }
}

/// Interactive callers request confirmation when creating or rotating a vault.
pub fn read_passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    let first = crate::cli::read_secret("Passphrase", false)?;
    if confirm && first != crate::cli::read_secret("Confirm passphrase", false)? {
        return Err(PocketError::Config("passphrases differ"));
    }
    Ok(first)
}

pub fn read_api_key() -> Result<Zeroizing<String>> {
    let key = crate::cli::read_secret("API key", true)?;
    validate_key(&key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::Fixture;
    use std::fs;

    fn secret(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.into())
    }
    fn provider() -> ProviderConfig {
        ProviderConfig {
            kind: ProviderKind::OpenAiChat,
            model: "test".into(),
            base_url: None,
            trusted_origin: false,
            key_env: None,
            context_window: 512,
            max_output_tokens: 32,
            effort: None,
            pricing: None,
        }
    }

    #[test]
    fn keyfile_unlocks_without_a_passphrase_and_lock_drops_all_entries() {
        let f = Fixture::new();
        let mut rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir(&rt.paths.data_dir).unwrap();
        let path = rt.paths.data_dir.join(KEYFILE);
        fs::write(&path, r#"{"b":"two","a":"one"}"#).unwrap();
        let cfg = provider();
        let route = CredentialBinding::for_route("a", &cfg, None);
        let mut vault = Vault::open(&rt).unwrap();
        let status = vault.status();
        assert!(!status.exists_on_disk && status.unlocked);
        assert_eq!(status.profiles, ["a", "b"]);
        assert_eq!(&*vault.key(&route, &cfg, None).unwrap(), "one");
        vault.lock();
        assert!(vault.entries.is_none());
        assert_eq!(vault.status(), VaultStatus::default());
        assert!(matches!(
            vault.key(&route, &cfg, None),
            Err(PocketError::VaultLocked)
        ));

        Arc::make_mut(&mut rt.paths).portable = false;
        let vault = Vault::open(&rt).unwrap();
        let key = |env| vault.key_from(&route, &cfg, None, |_| env).unwrap();
        assert_eq!(&*key(None), "one");
        assert_eq!(&*key(Some("environment".into())), "environment");
        assert!(!rt.paths.data_dir.join(PRIMARY).exists());
    }

    #[test]
    fn keyfile_rejects_malformed_duplicate_or_invalid_entries() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir(&rt.paths.data_dir).unwrap();
        let path = rt.paths.data_dir.join(KEYFILE);
        fs::write(&path, "{}").unwrap();
        assert_eq!(Vault::open(&rt).unwrap().status(), VaultStatus::default());
        for input in [
            "",
            "{",
            "[]",
            "null",
            r#"{"ok":"x"}{}"#,
            r#"{"a":"x","\u0061":"y"}"#,
            r#"{"../bad":"key"}"#,
            r#"{"":"key"}"#,
            r#"{"a":1}"#,
            r#"{"a":{"key":"v"}}"#,
            r#"{"a":"ok","b":""}"#,
            r#"{"a":"bad key"}"#,
            r#"{"a":"a\nb"}"#,
            &format!(r#"{{"{}":"key"}}"#, "a".repeat(65)),
            &format!(r#"{{"a":"{}"}}"#, "k".repeat(8193)),
        ] {
            fs::write(&path, input).unwrap();
            assert!(matches!(Vault::open(&rt), Err(PocketError::VaultFormat)));
        }
    }

    #[test]
    fn keyfile_enforces_profile_and_file_size_limits() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir(&rt.paths.data_dir).unwrap();
        let path = rt.paths.data_dir.join(KEYFILE);
        let mut profiles: BTreeMap<_, _> = (0..64).map(|n| (n.to_string(), "k")).collect();
        let mut bytes = serde_json::to_vec(&profiles).unwrap();
        bytes.resize(65_536, b' ');
        fs::write(&path, &bytes).unwrap();
        assert_eq!(Vault::open(&rt).unwrap().status().profiles.len(), 64);
        bytes.push(b' ');
        fs::write(&path, bytes).unwrap();
        assert!(matches!(Vault::open(&rt), Err(PocketError::VaultFormat)));
        profiles.insert("extra".into(), "k");
        fs::write(&path, serde_json::to_vec(&profiles).unwrap()).unwrap();
        assert!(matches!(Vault::open(&rt), Err(PocketError::VaultFormat)));
    }

    #[test]
    fn keyfile_must_be_a_regular_file() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir_all(rt.paths.data_dir.join(KEYFILE)).unwrap();
        assert!(matches!(Vault::open(&rt), Err(PocketError::Denied)));
        #[cfg(unix)]
        {
            let path = rt.paths.data_dir.join(KEYFILE);
            fs::remove_dir(&path).unwrap();
            std::os::unix::fs::symlink("missing", path).unwrap();
            assert!(matches!(Vault::open(&rt), Err(PocketError::ReparsePoint)));
        }
    }

    #[test]
    fn keyfile_never_overrides_an_encrypted_or_corrupt_primary() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir(&rt.paths.data_dir).unwrap();
        let path = rt.paths.data_dir.join(KEYFILE);
        let plain = r#"{"a":"plain","b":"other"}"#;
        fs::write(&path, plain).unwrap();
        let earlier = Vault::open(&rt).unwrap();
        let mut vault = Vault::open(&rt).unwrap();
        assert_eq!(
            vault
                .set("a", secret("sealed"), secret("fixture1"))
                .unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), plain);
        let cfg = provider();
        let route = CredentialBinding::for_route("a", &cfg, None);
        assert!(matches!(
            earlier.key(&route, &cfg, None),
            Err(PocketError::VaultChanged)
        ));
        let mut reopened = Vault::open(&rt).unwrap();
        assert!(reopened.status().exists_on_disk && !reopened.status().unlocked);
        assert!(matches!(
            reopened.key(&route, &cfg, None),
            Err(PocketError::VaultLocked)
        ));
        reopened.unlock(secret("fixture1")).unwrap();
        assert_eq!(reopened.status().profiles, ["a"]);
        assert_eq!(&*reopened.key(&route, &cfg, None).unwrap(), "sealed");
        fs::write(&path, "not JSON").unwrap();
        assert!(Vault::open(&rt).unwrap().status().exists_on_disk);
        fs::write(&path, plain).unwrap();
        fs::write(rt.paths.data_dir.join(PRIMARY), "broken").unwrap();
        let mut broken = Vault::open(&rt).unwrap();
        assert!(matches!(
            broken.unlock(secret("fixture1")),
            Err(PocketError::VaultFormat)
        ));
        assert!(!broken.status().unlocked);
    }

    #[test]
    fn frame_and_plaintext_limits_are_checked_before_kdf() {
        let mut h = [0; HEADER];
        h[..12].copy_from_slice(MAGIC);
        h[12..16].copy_from_slice(&VAULT_ITERATIONS.to_le_bytes());
        h[44] = 2;
        assert_eq!(check_header(&h, 66).unwrap(), 2);
        for i in (0..16).chain(44..48) {
            let mut bad = h;
            bad[i] ^= 1;
            assert!(matches!(
                check_header(&bad, 66),
                Err(PocketError::VaultFormat)
            ));
        }
        assert!(check_header(&h, 67).is_err());
        assert!(check_header(&h, 65).is_err());
        for bytes in [
            b"\x02\0\x01b\x01\0B\x01a\x01\0A".as_slice(),
            b"\x02\0\x01b\x01\0B\x01b\x01\0A",
            b"\0\0a",
            b"\x01\0\x01a\x02\0X",
            b"\x01\0\x01a\x01\0 ",
            b"\x01\0\x01?\x01\0x",
            &[65, 0],
        ] {
            assert!(decode(bytes).is_err());
        }
        let mut entries = Secrets::new();
        for id in 'a'..='h' {
            entries.insert(id.into(), secret(&"x".repeat(8192)));
        }
        assert!(matches!(encode(&entries), Err(PocketError::Limit(_))));
        entries.insert("h".into(), secret(&"y".repeat(8158)));
        let mut encoded = encode(&entries).unwrap();
        assert_eq!(encoded.len(), 65536);
        assert!(decode(&encoded).unwrap() == entries);
        let address = encoded.as_ptr();
        encoded.extend_from_slice(&[0; 16]);
        assert_eq!(address, encoded.as_ptr());
    }

    #[test]
    fn routes_and_environment_are_bound_before_release() {
        let f = Fixture::new();
        let mut vault = Vault::open(&f.runtime(StorageMode::UsbSafe)).unwrap();
        vault.entries = Some(Secrets::from([("a".into(), secret("fixture"))]));
        let mut cfg = provider();
        for kind in [
            ProviderKind::OpenAiChat,
            ProviderKind::OpenAiResponses,
            ProviderKind::Gemini,
            ProviderKind::Anthropic,
        ] {
            cfg.kind = kind;
            let route = CredentialBinding::for_route("a", &cfg, None);
            assert_eq!(
                &*vault
                    .key_from(&route, &cfg, None, |_| panic!("portable env"))
                    .unwrap(),
                "fixture"
            );
        }
        cfg.base_url = Some("https://api.anthropic.com.example/prefix".into());
        let route = CredentialBinding::for_route("a", &cfg, Some("http://proxy"));
        let mismatch = CredentialBinding::for_route("a", &cfg, None);
        assert!(vault.key(&route, &cfg, None).is_err());
        assert!(vault.key(&route, &cfg, Some(&mismatch)).is_err());
        assert!(vault.key(&route, &cfg, Some(&route)).is_ok());
        Arc::make_mut(&mut vault.rt.paths).portable = false;
        cfg.key_env = Some("CUSTOM".into());
        for bad in ["", "a b", "invalid\n"] {
            assert!(vault
                .key_from(&route, &cfg, Some(&route), |_| Some(bad.into()))
                .is_err());
        }
        let k = vault
            .key_from(&route, &cfg, Some(&route), |name| {
                assert_eq!(name, "CUSTOM");
                Some("env".into())
            })
            .unwrap();
        assert_eq!(&*k, "env");
        cfg.key_env = None;
        assert_eq!(
            &*vault
                .key_from(&route, &cfg, Some(&route), |name| {
                    assert_eq!(name, "ANTHROPIC_API_KEY");
                    None
                })
                .unwrap(),
            "fixture"
        );
        cfg.base_url = Some("https://relay.example/../x".into());
        let bad = CredentialBinding::for_route("a", &cfg, None);
        assert!(vault
            .key_from(&bad, &cfg, Some(&bad), |_| panic!("invalid route"))
            .is_err());
    }

    use std::sync::Arc;

    #[test]
    fn delete_authenticates_and_preserves_other_profiles_and_backup() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let mut v = Vault::open(&rt).unwrap();
        let pass = || secret("fixture1");
        assert_eq!(
            v.set("keep", secret("key1"), pass()).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(
            v.set("remove", secret("key2"), pass()).unwrap(),
            PublicationOutcome::Committed
        );
        let old = fs::read(rt.paths.data_dir.join(PRIMARY)).unwrap();
        assert!(v.delete("remove", secret("incorrect")).is_err());
        assert_eq!(fs::read(rt.paths.data_dir.join(PRIMARY)).unwrap(), old);
        assert_eq!(
            v.delete("remove", pass()).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(rt.paths.data_dir.join(BACKUP)).unwrap(), old);
        v.unlock(pass()).unwrap();
        assert_eq!(v.status().profiles, ["keep"]);
    }

    #[test]
    fn authenticated_edits_rotation_and_explicit_backup_recovery() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let path = rt.paths.data_dir.join(PRIMARY);
        let backup = rt.paths.data_dir.join(BACKUP);
        let mut vault = Vault::open(&rt).unwrap();
        let pass = || secret("fixture1");
        assert_eq!(
            vault.set("a", secret("one"), pass()).unwrap(),
            PublicationOutcome::Committed
        );
        let first = fs::read(&path).unwrap();
        assert!(!backup.exists());
        assert_eq!(&first[..12], MAGIC);
        let mut other = Vault::open(&rt).unwrap();
        assert!(matches!(
            other.unlock(secret("bad")),
            Err(PocketError::VaultAuthentication)
        ));
        assert!(other.status().profiles.is_empty());
        other.unlock(pass()).unwrap();
        assert!(matches!(
            other.unlock(secret("bad")),
            Err(PocketError::WrongPassphrase)
        ));
        other.lock();
        assert!(!other.status().unlocked);
        assert_eq!(
            other.set("b", secret("two"), pass()).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(&backup).unwrap(), first);
        assert!(matches!(
            vault.set("a", secret("stale"), pass()),
            Err(PocketError::VaultChanged)
        ));
        let second = fs::read(&path).unwrap();
        assert_ne!(first[16..44], second[16..44]);
        assert_eq!(
            other.rotate(pass(), secret("rotated")).unwrap(),
            PublicationOutcome::Committed
        );
        other.unlock(secret("rotated")).unwrap();
        assert_eq!(other.status().profiles, ["a", "b"]);
        assert_eq!(fs::read(&backup).unwrap(), second);
        let mut modified = fs::read(&path).unwrap();
        modified[33] ^= 1;
        fs::write(&path, &modified).unwrap();
        let mut recovered = Vault::open(&rt).unwrap();
        assert!(matches!(
            recovered.set("a", secret("lost"), secret("rotated")),
            Err(PocketError::VaultAuthentication)
        ));
        assert_eq!(fs::read(&path).unwrap(), modified);
        fs::write(&path, &modified[..40]).unwrap();
        assert!(matches!(
            recovered.unlock(pass()),
            Err(PocketError::VaultFormat)
        ));
        assert_eq!(
            recovered.recover_backup(pass()).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(&path).unwrap(), second);
        assert_eq!(fs::read(&backup).unwrap(), second);
        recovered.unlock(pass()).unwrap();
        assert_eq!(recovered.status().profiles, ["a", "b"]);
        let cfg = provider();
        let mut normalized = cfg.clone();
        normalized.base_url = Some("https://API.OPENAI.COM:443/".into());
        let binding = CredentialBinding::for_route("a", &normalized, None);
        assert_eq!(binding.base_url, "https://api.openai.com");
        assert_eq!(&*recovered.key(&binding, &normalized, None).unwrap(), "one");
        let route = CredentialBinding::for_route("a", &cfg, None);
        assert_eq!(&*recovered.key(&route, &cfg, None).unwrap(), "one");
        recovered.lock();
        assert!(matches!(
            recovered.key(&route, &cfg, None),
            Err(PocketError::VaultLocked)
        ));
        let mut readonly = Vault::open(&f.runtime(StorageMode::Ephemeral)).unwrap();
        assert!(matches!(
            readonly.set("a", secret("new"), pass()),
            Err(PocketError::ReadOnly)
        ));
        assert!(matches!(
            readonly.recover_backup(pass()),
            Err(PocketError::ReadOnly)
        ));
        assert_eq!(fs::read(&path).unwrap(), second);
    }
}
