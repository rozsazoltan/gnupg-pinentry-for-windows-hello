use crate::Secret;
use std::{ffi::c_void, ptr::null_mut, slice};
use windows_sys::{
    Win32::{
        Security::Credentials::*,
        System::Com::CoTaskMemFree,
        UI::{
            Controls::{TD_ERROR_ICON, TDCBF_OK_BUTTON, TaskDialog},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};
use zeroize::{Zeroize, Zeroizing};
const TITLE: *const u16 = w!("Windows Hello");
const SAVE_ERROR: &str = "Could not save with Windows Hello.";
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

pub fn message(title: &str, text: &str, confirm: bool) -> bool {
    let caption = wide(title);
    let title = if title.is_empty() {
        TITLE
    } else {
        caption.as_ptr()
    };
    let save_error = !confirm && text.starts_with(SAVE_ERROR);
    let style = if confirm {
        MB_OKCANCEL | MB_DEFBUTTON2
    } else if save_error {
        MB_OK | MB_ICONERROR
    } else {
        MB_OK
    };
    if save_error {
        let content = wide(text);
        let mut button = 0;
        if unsafe {
            TaskDialog(
                null_mut(),
                null_mut(),
                title,
                w!("Windows Hello"),
                content.as_ptr(),
                TDCBF_OK_BUTTON,
                TD_ERROR_ICON,
                &mut button,
            )
        } == 0
        {
            return button == 1;
        }
    }
    unsafe { MessageBoxW(null_mut(), wide(text).as_ptr(), title, style) == IDOK }
}

fn prompt_text(desc: &str, error: &str, label: &str, cache: bool) -> String {
    let hint = if cache {
        "Remember: protect this passphrase with Windows Hello."
    } else {
        ""
    };
    let label = if label.trim().eq_ignore_ascii_case("Passphrase:") {
        ""
    } else {
        label
    };
    [error, desc, label, hint]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

struct AuthBuffer {
    ptr: *mut c_void,
    size: u32,
}

impl Drop for AuthBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                slice::from_raw_parts_mut(self.ptr.cast::<u8>(), self.size as usize).zeroize();
                CoTaskMemFree(self.ptr);
            }
        }
    }
}

fn unpack_password(buffer: *const c_void, size: u32) -> Option<Secret> {
    let mut name_size = 0;
    let mut domain_size = 0;
    let mut password_size = 0;
    unsafe {
        CredUnPackAuthenticationBufferW(
            0,
            buffer,
            size,
            null_mut(),
            &mut name_size,
            null_mut(),
            &mut domain_size,
            null_mut(),
            &mut password_size,
        );
    }

    name_size = name_size.max(1);
    domain_size = domain_size.max(1);
    password_size = password_size.max(1);
    let mut name = Zeroizing::new(vec![0u16; name_size as usize]);
    let mut domain = Zeroizing::new(vec![0u16; domain_size as usize]);
    let mut password = Zeroizing::new(vec![0u16; password_size as usize]);
    if unsafe {
        CredUnPackAuthenticationBufferW(
            0,
            buffer,
            size,
            name.as_mut_ptr(),
            &mut name_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            password.as_mut_ptr(),
            &mut password_size,
        )
    } == 0
    {
        return None;
    }
    let end = password.iter().position(|&c| c == 0)?;
    let mut password_text = Zeroizing::new(String::with_capacity(end.checked_mul(3)?));
    for character in char::decode_utf16(password[..end].iter().copied()) {
        password_text.push(character.ok()?);
    }
    Some(Zeroizing::new(password_text.as_bytes().to_vec()))
}

pub(crate) fn key_identity(desc: &str) -> Option<(&str, String)> {
    // Move only an unambiguous quoted GnuPG user ID into the account field.
    let (before, rest) = desc.split_once('"')?;
    let (uid, after) = rest.split_once('"')?;
    let (name, email) = uid.strip_suffix('>')?.split_once('<')?;
    let (local, domain) = email.split_once('@')?;
    if name.trim().is_empty()
        || local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || after.contains('"')
        || uid.chars().any(char::is_control)
        || email.contains(['<', '>'])
        || email.contains(char::is_whitespace)
        || uid.encode_utf16().count() > 256
    {
        return None;
    }
    Some((
        uid,
        format!("{}\n{}", before.trim_end(), after.trim_start())
            .trim()
            .to_owned(),
    ))
}

pub fn ask(desc: &str, error: &str, label: &str, cache: bool) -> Option<(Secret, bool)> {
    let identity = key_identity(desc);
    let (account, details) = identity
        .as_ref()
        .map_or(("OpenPGP", desc), |(uid, details)| (*uid, details.as_str()));
    let text = wide(&prompt_text(details, error, label, cache));
    let ui = CREDUI_INFOW {
        cbSize: size_of::<CREDUI_INFOW>() as u32,
        pszCaptionText: TITLE,
        pszMessageText: text.as_ptr(),
        ..Default::default()
    };
    let name = Zeroizing::new(wide(account));
    let blank = Zeroizing::new(wide(""));
    let mut input_size = 0;
    unsafe {
        CredPackAuthenticationBufferW(
            CRED_PACK_GENERIC_CREDENTIALS,
            name.as_ptr(),
            blank.as_ptr(),
            null_mut(),
            &mut input_size,
        );
    }
    if input_size == 0 {
        return None;
    }
    let mut input = Zeroizing::new(vec![0; input_size as usize]);
    if unsafe {
        CredPackAuthenticationBufferW(
            CRED_PACK_GENERIC_CREDENTIALS,
            name.as_ptr(),
            blank.as_ptr(),
            input.as_mut_ptr(),
            &mut input_size,
        )
    } == 0
    {
        return None;
    }

    let mut auth_package = 0;
    let mut output_ptr = null_mut();
    let mut output_size = 0;
    let mut save = 0;
    let mut flags = CREDUIWIN_GENERIC | CREDUIWIN_IN_CRED_ONLY;
    if cache {
        flags |= CREDUIWIN_CHECKBOX;
    }
    let result = unsafe {
        CredUIPromptForWindowsCredentialsW(
            &ui,
            0,
            &mut auth_package,
            input.as_ptr().cast(),
            input_size,
            &mut output_ptr,
            &mut output_size,
            &mut save,
            flags,
        )
    };
    let output = AuthBuffer {
        ptr: output_ptr,
        size: output_size,
    };
    if result != 0 || output.ptr.is_null() || output.size == 0 {
        return None;
    }

    Some((
        unpack_password(output.ptr, output.size)?,
        cache && save != 0,
    ))
}

#[test]
fn identity_moves_only_a_single_quoted_uid() {
    let uid = "Ágnes (2026) <agnes+test@example.org>";
    let desc = format!("OpenPGP key:\n\"{uid}\"\nID ABCD");
    assert_eq!(
        key_identity(&desc),
        Some((uid, "OpenPGP key:\nID ABCD".into()))
    );
    assert!(key_identity(&format!("{desc}\n\"{uid}\"")).is_none());
    assert!(key_identity("\"No email\"").is_none());
    assert!(key_identity("\"Alice\nBob <a@b>\"").is_none());
    assert!(key_identity(&format!("\"{} <a@b>\"", "x".repeat(256))).is_none());
}

#[test]
fn complete_key_description_is_preserved_in_the_native_prompt() {
    let desc = "  Signing key: Ágnes\nFingerprint: 0123 4567\nCreated: 2026-01-03  ";
    assert_eq!(prompt_text(desc, "", "", false), desc);
    assert_eq!(
        prompt_text(desc, "Retry", "Passphrase: ", true),
        format!("Retry\n\n{desc}\n\nRemember: protect this passphrase with Windows Hello.")
    );
    assert_eq!(
        prompt_text(desc, "", "PIN:", false),
        format!("{desc}\n\nPIN:")
    );
}

#[test]
fn generic_credentials_roundtrip_unicode_without_ui() {
    let name = Zeroizing::new(wide("Ágnes (2026) <agnes+test@example.org>"));
    let expected = "pāssphrase 🔐";
    let password = Zeroizing::new(wide(expected));
    let mut packed_size = 0;
    unsafe {
        CredPackAuthenticationBufferW(
            CRED_PACK_GENERIC_CREDENTIALS,
            name.as_ptr(),
            password.as_ptr(),
            null_mut(),
            &mut packed_size,
        );
    }
    assert_ne!(packed_size, 0);

    let mut packed = Zeroizing::new(vec![0; packed_size as usize]);
    assert_ne!(
        unsafe {
            CredPackAuthenticationBufferW(
                CRED_PACK_GENERIC_CREDENTIALS,
                name.as_ptr(),
                password.as_ptr(),
                packed.as_mut_ptr(),
                &mut packed_size,
            )
        },
        0
    );
    assert_eq!(
        unpack_password(packed.as_ptr().cast(), packed_size)
            .unwrap()
            .as_slice(),
        expected.as_bytes()
    );
}
