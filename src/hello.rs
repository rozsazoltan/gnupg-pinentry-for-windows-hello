use crate::Secret;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    ptr::{null, null_mut},
    slice, thread,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, HANDLE, LocalFree, NTE_BAD_DATA, NTE_BAD_KEYSET, NTE_DEVICE_NOT_READY,
            NTE_NO_KEY, NTE_NOT_SUPPORTED, NTE_USER_CANCELLED,
        },
        Networking::WindowsWebServices::{
            WebAuthNGetApiVersionNumber, WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable,
        },
        Security::{
            Authorization::ConvertSidToStringSidW,
            Cryptography::{
                BCRYPT_RSA_ALGORITHM, MS_NGC_KEY_STORAGE_PROVIDER, NCRYPT_ALLOW_DECRYPT_FLAG,
                NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
                NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PKCS1_FLAG,
                NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY, NCRYPT_PROV_HANDLE,
                NCRYPT_USE_CONTEXT_PROPERTY, NCRYPT_WINDOW_HANDLE_PROPERTY,
                NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt,
                NCryptFinalizeKey, NCryptFreeObject, NCryptGetProperty, NCryptOpenKey,
                NCryptOpenStorageProvider, NCryptSetProperty,
            },
            GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::{
            SystemInformation::GetTickCount,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::{
            Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
            WindowsAndMessaging::GetForegroundWindow,
        },
    },
    core::{PCWSTR, w},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"PFW1";
const KEY_PREFIX: &str = "pfw";
const RSA_BITS: u32 = 2048;
const WRAPPED_LEN: usize = 256;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN + WRAPPED_LEN;
const NGC_CACHE_TYPE: PCWSTR = w!("NgcCacheType");
const NGC_CACHE_TYPE_LEGACY: PCWSTR = w!("NgcCacheTypeProperty");
const PROMPT_IDLE_MS: u32 = 500;
const PROMPT_POLL_MS: u32 = 50;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Cancelled,
    Unavailable,
    Windows(u32),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("The Windows Hello request was cancelled."),
            Self::Unavailable => {
                f.write_str("Windows Hello is unavailable or did not protect the key.")
            }
            Self::Windows(code) => write!(f, "Windows error 0x{code:08X}."),
        }
    }
}
use Error::Unavailable;
type Result<T> = std::result::Result<T, Error>;

pub fn available() -> bool {
    if unsafe { WebAuthNGetApiVersionNumber() } < 6 {
        return false;
    }
    let mut available = 0;
    let hr = unsafe { WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&mut available) };
    hr >= 0 && available != 0 && Provider::open().is_ok()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn status(hr: i32) -> Result<()> {
    let code = hr as u32;
    match code {
        0 => Ok(()),
        code if code == NTE_USER_CANCELLED as u32 || code == 0x800704c7 || code == 0x8010006e => {
            Err(Error::Cancelled)
        }
        code if code == NTE_NOT_SUPPORTED as u32 || code == NTE_DEVICE_NOT_READY as u32 => {
            Err(Unavailable)
        }
        code => Err(Error::Windows(code)),
    }
}

fn is_missing(code: u32) -> bool {
    code == NTE_BAD_KEYSET as u32 || code == NTE_NO_KEY as u32
}

fn wait_for_idle_with(mut idle_ms: impl FnMut() -> Option<u32>, mut sleep: impl FnMut(Duration)) {
    loop {
        let Some(elapsed) = idle_ms() else {
            return;
        };
        if elapsed >= PROMPT_IDLE_MS {
            return;
        }
        let delay = (PROMPT_IDLE_MS - elapsed).min(PROMPT_POLL_MS);
        sleep(Duration::from_millis(u64::from(delay)));
    }
}

fn wait_for_idle() {
    wait_for_idle_with(
        || {
            let mut info = LASTINPUTINFO {
                cbSize: size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if unsafe { GetLastInputInfo(&mut info) } == 0 {
                return None;
            }
            Some(unsafe { GetTickCount() }.wrapping_sub(info.dwTime))
        },
        thread::sleep,
    );
}

fn constant_time_eq(first: &[u8], second: &[u8]) -> bool {
    if first.len() != second.len() {
        return false;
    }
    first
        .iter()
        .zip(second)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn current_sid() -> std::result::Result<String, String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let token = Token(token);
    let mut required = 0u32;
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut required);
    }
    if required == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let word = size_of::<usize>();
    let mut buffer = vec![0usize; (required as usize).div_ceil(word)];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_ptr = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let length = (0..256)
        .take_while(|&index| unsafe { *sid_ptr.add(index) } != 0)
        .count();
    let sid = String::from_utf16(unsafe { slice::from_raw_parts(sid_ptr, length) })
        .map_err(|_| "Windows returned an invalid user SID.".to_owned());
    unsafe {
        LocalFree(sid_ptr.cast());
    }
    sid
}

fn key_name(sid: &str, grip: &str) -> Option<Vec<u16>> {
    if !crate::session::valid_grip(grip) {
        return None;
    }
    let name = format!("{sid}//{KEY_PREFIX}//{}", grip.to_ascii_uppercase());
    Some(name.encode_utf16().chain([0]).collect())
}

struct Provider(NCRYPT_PROV_HANDLE);
impl Provider {
    fn open() -> Result<Self> {
        let mut handle = 0;
        status(unsafe { NCryptOpenStorageProvider(&mut handle, MS_NGC_KEY_STORAGE_PROVIDER, 0) })?;
        if handle == 0 {
            return Err(Unavailable);
        }
        Ok(Self(handle))
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}

struct Key {
    handle: NCRYPT_KEY_HANDLE,
    _provider: Provider,
}
impl Drop for Key {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                NCryptFreeObject(self.handle);
            }
        }
    }
}

fn set_property(handle: NCRYPT_HANDLE, property: PCWSTR, value: &[u8]) -> Result<()> {
    let length = u32::try_from(value.len()).map_err(|_| Unavailable)?;
    status(unsafe { NCryptSetProperty(handle, property, value.as_ptr(), length, 0) })
}

fn set_u32(handle: NCRYPT_HANDLE, property: PCWSTR, value: u32) -> Result<()> {
    set_property(handle, property, &value.to_ne_bytes())
}

fn get_u32(handle: NCRYPT_HANDLE, property: PCWSTR) -> Result<u32> {
    let mut value = [0u8; 4];
    let mut length = 0;
    status(unsafe {
        NCryptGetProperty(
            handle,
            property,
            value.as_mut_ptr(),
            value.len() as u32,
            &mut length,
            0,
        )
    })?;
    if length != value.len() as u32 {
        return Err(Unavailable);
    }
    Ok(u32::from_ne_bytes(value))
}

impl Key {
    fn open(provider: Provider, name: &[u16]) -> Result<Self> {
        let mut handle = 0;
        status(unsafe { NCryptOpenKey(provider.0, &mut handle, name.as_ptr(), 0, 0) })?;
        if handle == 0 {
            return Err(Unavailable);
        }
        Ok(Self {
            handle,
            _provider: provider,
        })
    }

    fn create(provider: Provider, name: &[u16], title: &str) -> Result<Self> {
        let mut handle = 0;
        let hr = unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut handle,
                BCRYPT_RSA_ALGORITHM,
                name.as_ptr(),
                0,
                0,
            )
        };
        if let Err(error) = status(hr) {
            if handle != 0 {
                unsafe {
                    NCryptFreeObject(handle);
                }
            }
            return Err(error);
        }
        if handle == 0 {
            return Err(Unavailable);
        }
        let key = Self {
            handle,
            _provider: provider,
        };
        let setup = (|| {
            set_u32(key.handle, NCRYPT_LENGTH_PROPERTY, RSA_BITS)?;
            set_u32(key.handle, NCRYPT_EXPORT_POLICY_PROPERTY, 0)?;
            set_u32(
                key.handle,
                NCRYPT_KEY_USAGE_PROPERTY,
                NCRYPT_ALLOW_DECRYPT_FLAG,
            )?;
            if set_u32(key.handle, NGC_CACHE_TYPE, 1).is_err() {
                set_u32(key.handle, NGC_CACHE_TYPE_LEGACY, 1)?;
            }
            wait_for_idle();
            key.set_prompt_context(title)?;
            status(unsafe { NCryptFinalizeKey(key.handle, 0) })?;
            key.has_expected_protection()
                .then_some(())
                .ok_or(Unavailable)
        })();
        if let Err(error) = setup {
            let _ = key.delete();
            return Err(error);
        }
        Ok(key)
    }

    fn has_expected_protection(&self) -> bool {
        let Ok(usage) = get_u32(self.handle, NCRYPT_KEY_USAGE_PROPERTY) else {
            return false;
        };
        usage == NCRYPT_ALLOW_DECRYPT_FLAG
            && get_u32(self.handle, NCRYPT_LENGTH_PROPERTY) == Ok(RSA_BITS)
            && get_u32(self.handle, NCRYPT_EXPORT_POLICY_PROPERTY) == Ok(0)
            && get_u32(self.handle, NGC_CACHE_TYPE)
                .or_else(|_| get_u32(self.handle, NGC_CACHE_TYPE_LEGACY))
                == Ok(1)
    }

    fn set_prompt_context(&self, title: &str) -> Result<()> {
        let window = unsafe { GetForegroundWindow() };
        if !window.is_null() {
            let value = (window as isize).to_ne_bytes();
            match set_property(self.handle, NCRYPT_WINDOW_HANDLE_PROPERTY, &value) {
                Err(Error::Windows(code)) if code == NTE_BAD_DATA as u32 => {}
                Err(error) => return Err(error),
                Ok(()) => {}
            }
        }
        let context: Vec<u16> = title
            .encode_utf16()
            .map(|ch| if ch == 0 { b' ' as u16 } else { ch })
            .chain([0])
            .collect();
        let length = u32::try_from(context.len() * 2).map_err(|_| Unavailable)?;
        status(unsafe {
            NCryptSetProperty(
                self.handle,
                NCRYPT_USE_CONTEXT_PROPERTY,
                context.as_ptr().cast(),
                length,
                0,
            )
        })
    }

    fn encrypt(&self, file_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let mut required = 0u32;
        status(unsafe {
            NCryptEncrypt(
                self.handle,
                file_key.as_ptr(),
                file_key.len() as u32,
                null(),
                null_mut(),
                0,
                &mut required,
                NCRYPT_PAD_PKCS1_FLAG,
            )
        })?;
        if required as usize != WRAPPED_LEN {
            return Err(Unavailable);
        }
        let mut wrapped = Zeroizing::new(vec![0u8; WRAPPED_LEN]);
        let mut written = 0u32;
        status(unsafe {
            NCryptEncrypt(
                self.handle,
                file_key.as_ptr(),
                file_key.len() as u32,
                null(),
                wrapped.as_mut_ptr(),
                wrapped.len() as u32,
                &mut written,
                NCRYPT_PAD_PKCS1_FLAG,
            )
        })?;
        if written as usize != WRAPPED_LEN {
            return Err(Unavailable);
        }
        Ok(wrapped)
    }

    fn decrypt(&self, wrapped: &[u8], title: &str) -> Result<Zeroizing<[u8; 32]>> {
        if wrapped.len() != WRAPPED_LEN {
            return Err(Unavailable);
        }
        wait_for_idle();
        self.set_prompt_context(title)?;
        // Require a fresh gesture instead of accepting a cached Windows Hello PIN.
        set_u32(
            self.handle,
            NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY,
            1,
        )?;
        let mut output = Zeroizing::new([0u8; WRAPPED_LEN]);
        let mut written = 0u32;
        status(unsafe {
            NCryptDecrypt(
                self.handle,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                null(),
                output.as_mut_ptr(),
                output.len() as u32,
                &mut written,
                NCRYPT_PAD_PKCS1_FLAG,
            )
        })?;
        if written as usize != 32 {
            return Err(Unavailable);
        }
        let mut file_key = Zeroizing::new([0u8; 32]);
        file_key.copy_from_slice(&output[..32]);
        Ok(file_key)
    }

    fn delete(mut self) -> Result<()> {
        let hr = unsafe { NCryptDeleteKey(self.handle, 0) };
        if hr == 0 {
            self.handle = 0;
            Ok(())
        } else {
            status(hr)
        }
    }
}

struct Opened {
    key: Key,
    created: bool,
}

fn open_or_create_key(name: &[u16], title: &str) -> Result<Opened> {
    let provider = Provider::open()?;
    match Key::open(provider, name) {
        Ok(key) => {
            if key.has_expected_protection() {
                return Ok(Opened {
                    key,
                    created: false,
                });
            }
            key.delete()?;
        }
        Err(Error::Windows(code)) if is_missing(code) => {}
        Err(error) => return Err(error),
    }
    let key = Key::create(Provider::open()?, name, title)?;
    Ok(Opened { key, created: true })
}

fn open_existing_key(name: &[u16]) -> Result<Key> {
    let key = Key::open(Provider::open()?, name)?;
    if !key.has_expected_protection() {
        return Err(Unavailable);
    }
    Ok(key)
}

fn labels(desc: &str, grip: &str) -> (String, String) {
    let identity = crate::prompt::key_identity(desc);
    let details = identity
        .as_ref()
        .map_or(desc, |(_, details)| details.as_str());
    let mut ids = details
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let tag = match (ids.next(), ids.next()) {
        (Some(id), None) => id.to_ascii_uppercase(),
        _ => format!("grip {}", grip[..16.min(grip.len())].to_ascii_uppercase()),
    };
    match identity.and_then(|(uid, _)| uid.strip_suffix('>')?.split_once('<')) {
        Some((name, email)) => (email.to_owned(), format!("{} · {tag}", name.trim())),
        None => (format!("OpenPGP · {tag}"), format!("Signing key · {tag}")),
    }
}

fn prompt_title(desc: &str, grip: &str) -> String {
    let (_, display) = labels(desc, grip);
    format!("Unlock GPG passphrase · {display}")
}

fn seal(
    file_key: &[u8; 32],
    wrapped: &[u8],
    nonce: &[u8; NONCE_LEN],
    pin: &[u8],
    grip: &[u8],
) -> Result<Vec<u8>> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(Unavailable);
    }
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(nonce);
    header.extend_from_slice(wrapped);
    let mut aad = Vec::with_capacity(grip.len() + HEADER_LEN);
    aad.extend_from_slice(grip);
    aad.extend_from_slice(&header);
    let cipher = Aes256Gcm::new_from_slice(file_key).map_err(|_| Unavailable)?;
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: pin,
                aad: &aad,
            },
        )
        .map_err(|_| Unavailable)?;
    header.extend_from_slice(&encrypted);
    Ok(header)
}

fn open_with(
    data: &[u8],
    grip: &[u8],
    unwrap_key: impl FnOnce(&[u8]) -> Result<Zeroizing<[u8; 32]>>,
) -> Result<Secret> {
    if data.len() < HEADER_LEN + TAG_LEN || &data[..MAGIC.len()] != MAGIC {
        return Err(Unavailable);
    }
    let nonce = &data[MAGIC.len()..MAGIC.len() + NONCE_LEN];
    let wrapped = &data[MAGIC.len() + NONCE_LEN..HEADER_LEN];
    let file_key = unwrap_key(wrapped)?;
    let mut aad = Vec::with_capacity(grip.len() + HEADER_LEN);
    aad.extend_from_slice(grip);
    aad.extend_from_slice(&data[..HEADER_LEN]);
    Aes256Gcm::new_from_slice(&file_key[..])
        .map_err(|_| Unavailable)?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &data[HEADER_LEN..],
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Unavailable)
}

fn replace_record(path: &Path, record: &[u8]) -> io::Result<()> {
    let temp = path.with_extension(URL_SAFE_NO_PAD.encode(random::<16>()));
    let mut file = fs::File::create_new(&temp)?;
    let written = file.write_all(record).and_then(|_| file.sync_all());
    drop(file);
    let result = written.and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn save_record(
    key: &Key,
    path: &Path,
    pin: &[u8],
    grip: &str,
    title: &str,
) -> std::result::Result<(), String> {
    let file_key = Zeroizing::new(random::<32>());
    let wrapped = key
        .encrypt(&file_key)
        .map_err(|error| format!("Windows Hello encryption: {error}"))?;
    let confirmed = key
        .decrypt(&wrapped, title)
        .map_err(|error| format!("Windows Hello verification: {error}"))?;
    if !constant_time_eq(&file_key[..], &confirmed[..]) {
        return Err("Windows Hello returned different key material.".into());
    }
    let nonce = random::<NONCE_LEN>();
    let record = seal(&file_key, &wrapped, &nonce, pin, grip.as_bytes())
        .map_err(|error| format!("Could not encrypt the passphrase: {error}"))?;
    replace_record(path, &record)
        .map_err(|error| format!("Cannot write the encrypted record: {error}"))
}

pub fn save(path: &Path, pin: &[u8], desc: &str) -> std::result::Result<(), String> {
    let parent = path.parent().ok_or("Invalid cache directory.")?;
    fs::create_dir_all(parent).map_err(|e| format!("Cannot create the cache directory: {e}"))?;
    let grip = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| crate::session::valid_grip(s))
        .ok_or("Invalid cache record name.")?
        .to_ascii_uppercase();
    let sid = current_sid().map_err(|e| format!("Cannot identify the Windows user: {e}"))?;
    let name = key_name(&sid, &grip).ok_or("Invalid cache record name.")?;
    let title = prompt_title(desc, &grip);
    let opened =
        open_or_create_key(&name, &title).map_err(|e| format!("Windows Hello key: {e}"))?;
    let result = save_record(&opened.key, path, pin, &grip, &title);
    if let Err(reason) = result {
        if opened.created {
            return Err(match opened.key.delete() {
                Ok(()) => format!("{reason}\nThe new Windows Hello key was removed."),
                Err(error) => format!("{reason}\nWindows Hello key cleanup failed: {error}"),
            });
        }
        return Err(reason);
    }
    Ok(())
}

pub fn open(data: &[u8], grip: &[u8], desc: &str) -> Result<Secret> {
    let grip = std::str::from_utf8(grip).map_err(|_| Unavailable)?;
    if !crate::session::valid_grip(grip) {
        return Err(Unavailable);
    }
    let grip = grip.to_ascii_uppercase();
    let sid = current_sid().map_err(|_| Unavailable)?;
    let name = key_name(&sid, &grip).ok_or(Unavailable)?;
    let title = prompt_title(desc, &grip);
    let key = open_existing_key(&name)?;
    open_with(data, grip.as_bytes(), |wrapped| {
        key.decrypt(wrapped, &title)
    })
}

pub fn delete_key(grip: &str) -> std::result::Result<bool, String> {
    let sid = current_sid()?;
    let name = key_name(&sid, grip).ok_or("Invalid keygrip.")?;
    let provider = Provider::open().map_err(|e| format!("Windows Hello provider: {e}"))?;
    match Key::open(provider, &name) {
        Ok(key) => match key.delete() {
            Ok(()) => Ok(true),
            Err(Error::Windows(code)) if is_missing(code) => Ok(false),
            Err(error) => Err(format!("Cannot remove the Windows Hello key: {error}")),
        },
        Err(Error::Windows(code)) if is_missing(code) => Ok(false),
        Err(error) => Err(format!("Cannot open the Windows Hello key: {error}")),
    }
}

pub fn has_key(grip: &str) -> std::result::Result<bool, String> {
    let sid = current_sid()?;
    let name = key_name(&sid, grip).ok_or("Invalid keygrip.")?;
    let provider = Provider::open().map_err(|e| format!("Windows Hello provider: {e}"))?;
    match Key::open(provider, &name) {
        Ok(key) => Ok(key.has_expected_protection()),
        Err(Error::Windows(code)) if is_missing(code) => Ok(false),
        Err(error) => Err(format!("Cannot open the Windows Hello key: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRIP: &str = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
    const FILE_KEY: [u8; 32] = [0x42; 32];
    const WRAPPED: [u8; WRAPPED_LEN] = [0x77; WRAPPED_LEN];
    const NONCE: [u8; NONCE_LEN] = [0x22; NONCE_LEN];

    fn key_for(wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if wrapped == WRAPPED {
            Ok(Zeroizing::new(FILE_KEY))
        } else {
            Ok(Zeroizing::new([0x24; 32]))
        }
    }

    fn record(pin: &[u8], grip: &[u8]) -> Vec<u8> {
        seal(&FILE_KEY, &WRAPPED, &NONCE, pin, grip).unwrap()
    }

    fn rejects_before_key(data: &[u8]) {
        assert!(
            matches!(
                open_with(data, b"grip", |_| {
                    panic!("key requested for structurally invalid record")
                }),
                Err(Unavailable)
            ),
            "accepted malformed record of {} bytes",
            data.len()
        );
    }

    #[test]
    fn record_roundtrips_with_synthetic_wrapped_key() {
        let expected = b"pin\0with bytes";
        let saved = record(expected, b"keygrip");
        let opened = open_with(&saved, b"keygrip", key_for).unwrap();
        assert_eq!(&*opened, expected);
    }

    #[test]
    fn record_roundtrips_empty_pin() {
        let saved = record(b"", b"keygrip");
        assert!(open_with(&saved, b"keygrip", key_for).unwrap().is_empty());
    }

    #[test]
    fn wrong_wrapped_key_and_grip_are_rejected() {
        let saved = record(b"pin", b"keygrip");
        let wrong = [0x24; WRAPPED_LEN];
        assert!(matches!(
            open_with(&saved, b"keygrip", |_| key_for(&wrong)),
            Err(Unavailable)
        ));
        assert!(matches!(
            open_with(&saved, b"other-grip", key_for),
            Err(Unavailable)
        ));
    }

    #[test]
    fn malformed_records_are_rejected() {
        let saved = record(b"pin", b"grip");
        let mut bad_magic = saved.clone();
        bad_magic[0] ^= 0x80;
        let too_short = &saved[..HEADER_LEN + TAG_LEN - 1];
        for data in [
            &[][..],
            &[0][..],
            &saved[..MAGIC.len()][..],
            &bad_magic,
            too_short,
        ] {
            rejects_before_key(data);
        }
    }

    #[test]
    fn modified_header_and_ciphertext_are_rejected() {
        let saved = record(b"pin", b"grip");
        for index in [
            0,
            MAGIC.len(),
            MAGIC.len() + NONCE_LEN,
            HEADER_LEN - 1,
            HEADER_LEN,
            saved.len() - 1,
        ] {
            let mut modified = saved.clone();
            modified[index] ^= 0x80;
            assert!(
                matches!(
                    open_with(&modified, b"grip", |_| Ok(Zeroizing::new(FILE_KEY))),
                    Err(Unavailable)
                ),
                "accepted modified byte at offset {index}"
            );
        }
    }

    #[test]
    fn seal_rejects_invalid_wrapped_lengths() {
        assert!(matches!(
            seal(&FILE_KEY, &[0; WRAPPED_LEN - 1], &NONCE, b"pin", b"grip"),
            Err(Unavailable)
        ));
        assert!(matches!(
            seal(&FILE_KEY, &[0; WRAPPED_LEN + 1], &NONCE, b"pin", b"grip"),
            Err(Unavailable)
        ));
    }

    #[test]
    fn key_names_are_scoped_and_require_valid_grips() {
        let name = key_name("S-1-5-21-1", &GRIP.to_ascii_lowercase()).unwrap();
        let expected: Vec<u16> = format!("S-1-5-21-1//pfw//{GRIP}")
            .encode_utf16()
            .chain([0])
            .collect();
        assert_eq!(name, expected);
        assert!(key_name("S-1-5-21-1", "not-a-grip").is_none());
        assert!(key_name("S-1-5-21-1", &format!("{GRIP}0")).is_none());
    }

    #[test]
    fn prompt_labels_distinguish_keys_without_guessing_ambiguous_ids() {
        let desc = "\"Ágnes (2026) <agnes@example.org>\"\nRSA key, ID 112233445566aabb, created";
        assert_eq!(
            labels(desc, GRIP),
            (
                "agnes@example.org".into(),
                "Ágnes (2026) · 112233445566AABB".into()
            )
        );
        assert_eq!(
            labels("ID 1111111111111111 2222222222222222", GRIP).0,
            "OpenPGP · grip ABCDEF0123456789"
        );
        assert_eq!(
            prompt_title(desc, GRIP),
            "Unlock GPG passphrase · Ágnes (2026) · 112233445566AABB"
        );
    }

    #[test]
    fn errors_map_cancellation_and_unavailability() {
        assert!(matches!(status(0), Ok(())));
        for hr in [
            NTE_USER_CANCELLED,
            0x800704c7u32 as i32,
            0x8010006eu32 as i32,
        ] {
            assert!(matches!(status(hr), Err(Error::Cancelled)));
        }
        for hr in [NTE_NOT_SUPPORTED, NTE_DEVICE_NOT_READY] {
            assert!(matches!(status(hr), Err(Unavailable)));
        }
        assert!(matches!(status(-1), Err(Error::Windows(u32::MAX))));
        assert_eq!(
            status(-1).unwrap_err().to_string(),
            "Windows error 0xFFFFFFFF."
        );
    }

    #[test]
    fn comparison_checks_every_byte() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"samf"));
        assert!(!constant_time_eq(b"same", b"sam"));
    }

    #[test]
    fn waits_until_keyboard_and_mouse_are_idle() {
        let mut states = [Some(0), Some(200), Some(499), Some(500)].into_iter();
        let mut sleeps = Vec::new();
        wait_for_idle_with(|| states.next().flatten(), |duration| sleeps.push(duration));
        assert_eq!(
            sleeps,
            [
                Duration::from_millis(50),
                Duration::from_millis(50),
                Duration::from_millis(1),
            ]
        );
        let mut calls = 0;
        wait_for_idle_with(
            || {
                calls += 1;
                None
            },
            |_| panic!("slept without input information"),
        );
        assert_eq!(calls, 1);
    }

    #[test]
    #[ignore = "requires interactive Windows Hello approval"]
    fn live_roundtrip_and_cleanup() {
        let dir = Path::new("target").join(format!("pfw-live-hello-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let grip = "F".repeat(40);
        let path = dir.join(&grip);
        let desc = "\"Live Test <live@example.invalid>\"\nRSA key, ID 112233445566AABB";
        let result = (|| -> std::result::Result<(), String> {
            if has_key(&grip)? {
                return Err("test key existed before save".into());
            }
            save(&path, b"live-check-pin", desc)?;
            if !has_key(&grip)? {
                return Err("saved Windows Hello key was not reported".into());
            }
            let data = fs::read(&path).map_err(|error| error.to_string())?;
            let opened = open(&data, grip.as_bytes(), desc).map_err(|error| error.to_string())?;
            if &*opened != b"live-check-pin" {
                return Err("decrypted passphrase differs".into());
            }
            if !delete_key(&grip)? {
                return Err("test key missing during cleanup".into());
            }
            if has_key(&grip)? {
                return Err("Windows Hello key still exists after delete".into());
            }
            Ok(())
        })();
        let _ = delete_key(&grip);
        let _ = fs::remove_dir_all(&dir);
        result.unwrap();
    }
}
