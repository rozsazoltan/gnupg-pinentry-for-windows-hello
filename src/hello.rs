use crate::Secret;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{fs, path::Path, ptr::null_mut, slice};
use windows_sys::{
    Win32::{Networking::WindowsWebServices::*, UI::WindowsAndMessaging::GetForegroundWindow},
    core::w,
};
use zeroize::Zeroizing;

// A reserved domain keeps browser origins outside the native app's RP.
const RP: *const u16 = w!("net.datarose.gnupg-pinentry-for-windows-hello.invalid");
const PLATFORM: u32 = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
const UV: u32 = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;

#[derive(Debug)]
pub enum Error {
    Cancelled,
    Unavailable,
}
use Error::Unavailable;
type Result<T> = std::result::Result<T, Error>;

pub fn available() -> bool {
    if unsafe { WebAuthNGetApiVersionNumber() } < 6 {
        return false;
    }
    let mut authenticator_available: i32 = 0;
    let hr = unsafe {
        WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&mut authenticator_available)
    };
    hr >= 0 && authenticator_available != 0
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn webauthn_result(hr: i32) -> Result<()> {
    match hr as u32 {
        0 => Ok(()),
        0x800704c7 | 0x80090036 => Err(Error::Cancelled),
        _ => Err(Unavailable),
    }
}

fn client(op: &str, call: impl FnOnce(&WEBAUTHN_CLIENT_DATA) -> i32) -> Result<()> {
    if unsafe { WebAuthNGetApiVersionNumber() } < 6 {
        return Err(Unavailable);
    }
    let challenge = URL_SAFE_NO_PAD.encode(random::<32>());
    let json = format!(
        r#"{{"type":"webauthn.{op}","challenge":"{challenge}","origin":"https://{}.invalid"}}"#,
        crate::APP
    );
    let hr = call(&WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: json.len() as u32,
        pbClientDataJSON: json.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    });
    webauthn_result(hr)
}

fn register() -> Result<Vec<u8>> {
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: 1,
        pwszId: RP,
        pwszName: w!("GnuPG Windows Hello"),
        ..Default::default()
    };
    let mut user_id = random::<32>();
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: 1,
        cbId: 32,
        pbId: user_id.as_mut_ptr(),
        pwszName: w!("GnuPG"),
        pwszDisplayName: w!("GnuPG passphrase"),
        ..Default::default()
    };
    let mut es256 = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: 1,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: -7,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: 1,
        pCredentialParameters: &mut es256,
    };
    let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: 6,
        dwAuthenticatorAttachment: PLATFORM,
        dwUserVerificationRequirement: UV,
        bEnablePrf: 1,
        bRequireResidentKey: 1,
        ..Default::default()
    };
    let mut ptr = null_mut();
    client("create", |data| unsafe {
        WebAuthNAuthenticatorMakeCredential(
            GetForegroundWindow(),
            &rp,
            &user,
            &params,
            data,
            &opts,
            &mut ptr,
        )
    })?;
    // Copy only the credential identifier while Windows owns the attestation.
    unsafe {
        let a = ptr.as_ref().ok_or(Unavailable)?;
        let id = if a.dwVersion >= 5
            && a.bPrfEnabled != 0
            && !a.pbCredentialId.is_null()
            && (1..=1024).contains(&a.cbCredentialId)
        {
            Ok(slice::from_raw_parts(a.pbCredentialId, a.cbCredentialId as usize).to_vec())
        } else {
            Err(Unavailable)
        };
        WebAuthNFreeCredentialAttestation(ptr);
        id
    }
}

fn cipher(id: &[u8], salt: &[u8]) -> Result<Aes256Gcm> {
    let mut cred = WEBAUTHN_CREDENTIAL {
        dwVersion: 1,
        cbId: id.len() as u32,
        pbId: id.as_ptr().cast_mut(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    };
    let mut input = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: salt.len() as u32,
        pbFirst: salt.as_ptr().cast_mut(),
        ..Default::default()
    };
    let mut values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &mut input,
        ..Default::default()
    };
    let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: 6,
        dwAuthenticatorAttachment: PLATFORM,
        dwUserVerificationRequirement: UV,
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: 1,
            pCredentials: &mut cred,
        },
        pHmacSecretSaltValues: &mut values,
        ..Default::default()
    };
    let mut ptr = null_mut();
    client("get", |data| unsafe {
        WebAuthNAuthenticatorGetAssertion(GetForegroundWindow(), RP, data, &opts, &mut ptr)
    })?;
    unsafe {
        let a = ptr.as_ref().ok_or(Unavailable)?;
        let key = if a.dwVersion >= 3
            && let Some(s) = a.pHmacSecret.as_ref()
            && s.cbFirst == 32
            && !s.pbFirst.is_null()
        {
            Aes256Gcm::new_from_slice(slice::from_raw_parts(s.pbFirst, 32)).map_err(|_| Unavailable)
        } else {
            Err(Unavailable)
        };
        WebAuthNFreeAssertion(ptr);
        key
    }
}

fn seal(
    id: &[u8],
    salt: &[u8; 32],
    nonce: &[u8; 12],
    cipher: &Aes256Gcm,
    pin: &[u8],
    grip: &[u8],
) -> Result<Vec<u8>> {
    if !(1..=1024).contains(&id.len()) {
        return Err(Unavailable);
    }
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: pin,
                aad: grip,
            },
        )
        .map_err(|_| Unavailable)?;
    let mut record = Vec::with_capacity(46 + id.len() + encrypted.len());
    record.extend_from_slice(
        &u16::try_from(id.len())
            .map_err(|_| Unavailable)?
            .to_le_bytes(),
    );
    record.extend_from_slice(salt);
    record.extend_from_slice(nonce);
    record.extend_from_slice(id);
    record.extend_from_slice(&encrypted);
    Ok(record)
}

pub fn save(path: &Path, pin: &[u8]) -> Result<()> {
    let id = register()?;
    let salt = random::<32>();
    let nonce = random::<12>();
    let grip = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Unavailable)?;
    let key = cipher(&id, &salt)?;
    let record = seal(&id, &salt, &nonce, &key, pin, grip.as_bytes())?;
    fs::create_dir_all(path.parent().ok_or(Unavailable)?).map_err(|_| Unavailable)?;
    fs::write(path, record).map_err(|_| Unavailable)
}

fn open_with(
    data: &[u8],
    grip: &[u8],
    key: impl FnOnce(&[u8], &[u8]) -> Result<Aes256Gcm>,
) -> Result<Secret> {
    if data.len() < 2 {
        return Err(Unavailable);
    }
    let len = u16::from_le_bytes([data[0], data[1]]) as usize;
    if !(1..=1024).contains(&len) || data.len() < 46 + len + 16 {
        return Err(Unavailable);
    }
    let (id, msg) = data[46..].split_at(len);
    key(id, &data[2..34])?
        .decrypt(Nonce::from_slice(&data[34..46]), Payload { msg, aad: grip })
        .map(Zeroizing::new)
        .map_err(|_| Unavailable)
}

pub fn open(data: &[u8], grip: &[u8]) -> Result<Secret> {
    open_with(data, grip, cipher)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &[u8] = b"credential-id";
    const SALT: [u8; 32] = [0x11; 32];
    const NONCE: [u8; 12] = [0x22; 12];

    fn key_for(id: &[u8], salt: &[u8]) -> Result<Aes256Gcm> {
        let key = if id == ID && salt == SALT.as_slice() {
            [0x42; 32]
        } else {
            [0x24; 32]
        };
        Aes256Gcm::new_from_slice(&key).map_err(|_| Unavailable)
    }

    fn record(pin: &[u8], grip: &[u8]) -> Vec<u8> {
        let key = key_for(ID, &SALT).unwrap();
        seal(ID, &SALT, &NONCE, &key, pin, grip).unwrap()
    }

    fn rejects_before_key(data: &[u8]) {
        assert!(
            matches!(
                open_with(data, b"grip", |_, _| {
                    panic!("key requested for structurally invalid record")
                }),
                Err(Unavailable)
            ),
            "accepted malformed record of {} bytes",
            data.len()
        );
    }

    #[test]
    fn record_roundtrips_with_synthetic_prf_key() {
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
    fn wrong_key_and_grip_are_rejected() {
        let saved = record(b"pin", b"keygrip");
        let wrong_key = Aes256Gcm::new_from_slice(&[0x24; 32]).unwrap();
        assert!(matches!(
            open_with(&saved, b"keygrip", |_, _| Ok(wrong_key)),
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
        let mut bad_zero_len = saved.clone();
        bad_zero_len[..2].copy_from_slice(&0u16.to_le_bytes());
        let mut bad_large_len = saved.clone();
        bad_large_len[..2].copy_from_slice(&1025u16.to_le_bytes());
        let mut truncated_id = saved.clone();
        truncated_id[..2].copy_from_slice(&1024u16.to_le_bytes());
        let mut missing_tag_byte = record(b"", b"grip");
        missing_tag_byte.pop();
        let mut truncated_nonempty = record(b"pin", b"grip");
        truncated_nonempty.pop();

        for data in [
            &[][..],
            &[0][..],
            &bad_zero_len,
            &bad_large_len,
            &truncated_id,
            &missing_tag_byte,
        ] {
            rejects_before_key(data);
        }
        assert!(matches!(
            open_with(&truncated_nonempty, b"grip", key_for),
            Err(Unavailable)
        ));
    }

    #[test]
    fn modified_salt_nonce_id_ciphertext_and_tag_are_rejected() {
        let saved = record(b"pin", b"grip");
        let encrypted_start = 46 + ID.len();
        for index in [2, 34, 46, encrypted_start, saved.len() - 1] {
            let mut modified = saved.clone();
            modified[index] ^= 0x80;
            assert!(
                matches!(open_with(&modified, b"grip", key_for), Err(Unavailable)),
                "accepted modified byte at offset {index}"
            );
        }
    }

    #[test]
    fn seal_rejects_invalid_credential_id_lengths() {
        let key = key_for(ID, &SALT).unwrap();
        assert!(matches!(
            seal(&[], &SALT, &NONCE, &key, b"pin", b"grip"),
            Err(Unavailable)
        ));
        assert!(matches!(
            seal(&[0; 1025], &SALT, &NONCE, &key, b"pin", b"grip"),
            Err(Unavailable)
        ));
    }

    #[test]
    fn webauthn_cancellation_remains_distinct() {
        assert!(matches!(webauthn_result(0), Ok(())));
        for hr in [0x800704c7u32, 0x80090036u32] {
            assert!(matches!(webauthn_result(hr as i32), Err(Error::Cancelled)));
        }
        assert!(matches!(webauthn_result(-1), Err(Unavailable)));
    }
}
