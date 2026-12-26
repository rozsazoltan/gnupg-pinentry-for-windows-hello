use crate::Secret;
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{Security::Credentials::*, UI::WindowsAndMessaging::*},
    core::w,
};
use zeroize::Zeroizing;

const TITLE: *const u16 = w!("GnuPG • Windows Hello");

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
    let style = if confirm {
        MB_OKCANCEL | MB_DEFBUTTON2
    } else {
        MB_OK
    };
    unsafe { MessageBoxW(null_mut(), wide(text).as_ptr(), title, style) == IDOK }
}

fn prompt_text(desc: &str, error: &str, label: &str, cache: bool) -> String {
    let hint = if cache {
        "Check Remember to protect this passphrase with Windows Hello."
    } else {
        ""
    };
    [error, desc, label, hint]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn ask(desc: &str, error: &str, label: &str, cache: bool) -> Option<(Secret, bool)> {
    let text = wide(&prompt_text(desc, error, label, cache));
    let ui = CREDUI_INFOW {
        cbSize: size_of::<CREDUI_INFOW>() as u32,
        pszCaptionText: TITLE,
        pszMessageText: text.as_ptr(),
        ..Default::default()
    };
    let mut name = wide("GnuPG");
    name.resize(514, 0);
    let mut pass = Zeroizing::new([0u16; 257]);
    let mut save = 0;
    let mut flags = CREDUI_FLAGS_GENERIC_CREDENTIALS
        | CREDUI_FLAGS_ALWAYS_SHOW_UI
        | CREDUI_FLAGS_DO_NOT_PERSIST
        | CREDUI_FLAGS_KEEP_USERNAME;
    if cache {
        flags |= CREDUI_FLAGS_SHOW_SAVE_CHECK_BOX;
    }
    let result = unsafe {
        CredUIPromptForCredentialsW(
            &ui,
            TITLE,
            null(),
            0,
            name.as_mut_ptr(),
            name.len() as u32,
            pass.as_mut_ptr(),
            pass.len() as u32,
            &mut save,
            flags,
        )
    };
    if result != 0 {
        return None;
    }
    let end = pass.iter().position(|&c| c == 0)?;
    Some((
        Zeroizing::new(String::from_utf16(&pass[..end]).ok()?.into_bytes()),
        cache && save != 0,
    ))
}

#[test]
fn complete_key_description_is_preserved_in_the_native_prompt() {
    let desc = "  Signing key: Ágnes\nFingerprint: 0123 4567\nCreated: 2026-01-03  ";
    assert_eq!(prompt_text(desc, "", "", false), desc);
    assert!(
        prompt_text(desc, "Retry", "Passphrase:", true)
            .starts_with(&format!("Retry\n{desc}\nPassphrase:\n"))
    );
}
