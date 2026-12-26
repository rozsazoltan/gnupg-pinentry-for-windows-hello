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

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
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
    match hr as u32 {
        0 => Ok(()),
        0x800704c7 | 0x80090036 => Err(Error::Cancelled),
        _ => Err(Unavailable),
    }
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

pub fn save(path: &Path, pin: &[u8]) -> Result<()> {
    let id = register()?;
    let salt = random::<32>();
    let nonce = random::<12>();
    let grip = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Unavailable)?;
    let encrypted = cipher(&id, &salt)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: pin,
                aad: grip.as_bytes(),
            },
        )
        .map_err(|_| Unavailable)?;
    let record = [
        &(id.len() as u16).to_le_bytes()[..],
        &salt,
        &nonce,
        &id,
        &encrypted,
    ]
    .concat();
    fs::create_dir_all(path.parent().ok_or(Unavailable)?).map_err(|_| Unavailable)?;
    fs::write(path, record).map_err(|_| Unavailable)
}

pub fn open(data: &[u8], grip: &[u8]) -> Result<Secret> {
    if data.len() < 64 {
        return Err(Unavailable);
    }
    let len = u16::from_le_bytes([data[0], data[1]]) as usize;
    if !(1..=1024).contains(&len) || data.len() <= 46 + len + 16 {
        return Err(Unavailable);
    }
    let (id, msg) = data[46..].split_at(len);
    cipher(id, &data[2..34])?
        .decrypt(Nonce::from_slice(&data[34..46]), Payload { msg, aad: grip })
        .map(Zeroizing::new)
        .map_err(|_| Unavailable)
}
