#[path = "../src/session.rs"]
mod session;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
type Secret = zeroize::Zeroizing<Vec<u8>>;
const APP: &str = "protocol-test";
const VERSION: &str = "1.2.3";
const GRIP: &str = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";

// Only the desktop and authenticator are stand-ins. Exercise the real session loop.
mod prompt {
    use super::*;
    thread_local! {
        pub static NOTICE: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }
    pub fn ask(desc: &str, error: &str, label: &str, cache: bool) -> Option<(Secret, bool)> {
        let value = match desc {
            "cancel" => return None,
            "slow" => {
                std::thread::sleep(std::time::Duration::from_secs(2));
                "late".to_string()
            }
            "oversize" => "x".repeat(256),
            "echo" => format!("{error}{label}"),
            _ if label == "Echo description" => desc.to_owned(),
            "different" => "first passphrase1".into(),
            "short" => "short".into(),
            "letters" => "onlyletters".into(),
            "eightletters" => "abcdefgh".into(),
            "long" => "long passphrase1".into(),
            "Repeat the GnuPG passphrase" => "long passphrase1".into(),
            "escape" => "%\n\r".into(),
            _ => if cache { "offered" } else { "typed" }.into(),
        };
        Some((Secret::new(value.into_bytes()), cache && desc == "remember"))
    }

    pub fn message(title: &str, text: &str, confirm: bool) -> bool {
        NOTICE.replace(text.to_owned());
        !confirm || (title == "Sign" && text == "Proceed?")
    }
}

mod hello {
    use super::*;
    pub enum Error {
        Cancelled,
        Unavailable,
    }
    thread_local! { pub static AVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) }; }
    pub fn available() -> bool {
        AVAILABLE.get()
    }
    pub fn save(path: &Path, _: &[u8], _: &str) -> std::io::Result<()> {
        fs::write(path, b"record")
    }
    pub fn open(record: &[u8], _: &[u8], _: &str) -> Result<Secret, Error> {
        match record {
            b"record" => Ok(Secret::new(b"cached".to_vec())),
            b"cancel" => Err(Error::Cancelled),
            _ => Err(Error::Unavailable),
        }
    }
}

struct Home(PathBuf);
impl Home {
    fn new() -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "session-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap()
            ));
        fs::create_dir_all(&path).unwrap();
        fs::create_dir(path.join(APP)).unwrap();
        Self(path)
    }
    fn record(&self) -> PathBuf {
        self.0.join(APP).join(GRIP)
    }
    fn run(&self, commands: &str) -> String {
        let input =
            format!("OPTION allow-external-password-cache\nSETKEYINFO n/{GRIP}\n{commands}\nBYE\n");
        run(input.as_bytes(), 1252, Some(&self.0))
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn run(input: &[u8], page: u32, home: Option<&Path>) -> String {
    let mut output = Vec::new();
    session::run(input, &mut output, page, home).unwrap();
    String::from_utf8(output).unwrap()
}
fn send(input: &str) -> String {
    run(input.as_bytes(), 1252, None)
}

#[test]
fn session_commands_and_timeout_compatibility() {
    for cmd in [
        "OPTION allow-external-password-cache",
        "OPTION default-ok=Yes",
        "OPTION default-cancel=No",
        "OPTION default-notok=Later",
        "OPTION default-prompt=Secret",
        "OPTION grab",
        "OPTION no-grab",
        "OPTION not-known=1",
        "SETTITLE Sign",
        "SETDESC Key 42",
        "SETDESC Device AB:CD",
        "SETDESC Card%0AReader",
        "SETPROMPT Password:",
        "SETOK Yes",
        "SETCANCEL No",
        "SETNOTOK Later",
        "SETTIMEOUT 1",
        "SETTIMEOUT invalid",
        "SETKEYINFO test",
        "SETKEYINFO --clear",
        "RESET",
        "CLEARPASSPHRASE n/absent",
    ] {
        let output = send(&format!("{cmd}\nBYE\nGETPIN\n"));
        assert_eq!(
            output.lines().filter(|s| s.starts_with("OK")).count(),
            3,
            "{cmd}"
        );
        assert!(!output.contains("ERR") && !output.contains("D "), "{cmd}");
    }
}

#[test]
fn malformed_commands_are_rejected() {
    for cmd in [
        "GETINFO",
        "GETINFO a b",
        "OPTION",
        "SETTITLE",
        "SETDESC",
        "SETERROR",
        "SETPROMPT",
        "SETREPEAT",
        "SETREPEATERROR",
        "SETOK",
        "SETCANCEL",
        "SETNOTOK",
        "SETKEYINFO",
        "SETKEYINFO a b",
        "CLEARPASSPHRASE",
        "CLEARPASSPHRASE a b",
        "SETTIMEOUT %FC",
        "SETKEYINFO n/%FC",
        "CLEARPASSPHRASE %FC",
        "SETPROMPT %",
        "SETPROMPT %zz",
        "SETDESC %00",
        "GETINFO unknown",
    ] {
        assert!(send(cmd).contains("ERR 67109144"), "{cmd}");
    }
}

#[test]
fn info_and_response_framing() {
    let reply = send(
        "# comment\r\nGETINFO version\r\nGETINFO pid\nGETINFO flavor\nGETINFO ttyinfo\nSETDESC escape\nGETPIN\n",
    );
    assert!(reply.contains(&format!(
        "D 1.2.3\nOK\nD {}\nOK\nD pfw\nOK\nD CONOUT$ w32\nOK\n",
        std::process::id()
    )));
    assert!(reply.ends_with("D %25%0A%0D\nOK\n"));
}

#[test]
fn hungarian_key_description_survives_native_mixed_and_reencoded_input() {
    let expected = "Kulcs: Rózsa Zoltán, őű";
    for (page, value) in [
        (1250, expected),
        (1250, "Kulcs: R%F3zsa Zolt%E1n, %F5%FB"),
        (1250, "Kulcs: Rózsa Zoltán, %F5%FB"),
        (1252, "Kulcs: RÃ³zsa ZoltÃ¡n, Å‘Å±"),
        (1250, "Kulcs: RĂłzsa ZoltĂˇn, Ĺ‘Ĺ±"),
    ] {
        let input = format!("SETDESC {value}\nSETPROMPT Echo description\nGETPIN\n");
        let output = run(input.as_bytes(), page, None);
        assert!(
            output.contains(&format!("D {expected}\n")),
            "{value}: {output}"
        );
    }
}

#[test]
fn localized_text_uses_utf8_first_then_native_codepage() {
    for (page, input, expected) in [
        (1252, &b"\xe9%80"[..], "é€"),
        (1251, b"%DF", "Я"),
        (932, b"%82%A0", "あ"),
        (1251, "árvíz".as_bytes(), "árvíz"),
    ] {
        let input = [
            &b"SETDESC echo\nSETERROR "[..],
            input,
            b"\nSETPROMPT !\nGETPIN\n",
        ]
        .concat();
        assert!(run(&input, page, None).contains(&format!("D {expected}!")));
    }
    assert!(run(b"SETDESC \xff\n", 65001, None).contains("ERR 67109144"));
    assert!(!run(b"OPTION ignored=\xff\n", 65001, None).contains("ERR"));
}

#[test]
fn prompts_cancel_repeat_and_size_limit() {
    for (cmd, code) in [
        ("SETDESC cancel", 83886179),
        ("SETDESC different\nSETREPEAT Again", 83886091),
        ("SETDESC oversize", 83886147),
    ] {
        let reply = send(&format!("{cmd}\nGETPIN\n"));
        assert!(reply.contains(&format!("ERR {code}")) && !reply.contains("D "));
    }
    assert!(
        send("SETDESC long\nSETREPEAT Again\nGETPIN\nGETPIN\n")
            .ends_with("S PIN_REPEATED\nD long passphrase1\nOK\nD long passphrase1\nOK\n")
    );
    let reply = send("SETDESC long\nSETREPEAT Again\nGETPIN\n");
    assert!(reply.ends_with("S PIN_REPEATED\nD long passphrase1\nOK\n"));
    for (description, value) in [
        ("short", "short"),
        ("letters", "onlyletters"),
        ("eightletters", "abcdefgh"),
    ] {
        let reply = send(&format!("SETDESC {description}\nSETREPEAT Again\nGETPIN\n"));
        assert!(reply.contains("ERR 83886091") && !reply.contains("D "));
        assert!(!reply.contains(&format!("D {value}")));
    }
    // A failed attempt returns to the caller; a new attempt can still succeed.
    assert!(
        send("SETDESC long\nSETREPEAT Again\nGETPIN\n")
            .ends_with("S PIN_REPEATED\nD long passphrase1\nOK\n")
    );
}

#[test]
fn timed_out_prompt_cannot_send_a_late_answer() {
    let reply = send("SETTIMEOUT 1\nSETDESC slow\nGETPIN\nGETPIN\n");
    assert!(reply.contains("ERR 83886142") && !reply.contains("D "));
}

#[test]
fn confirmation_title_reset_and_message() {
    let reply = send(
        "SETTITLE Sign\nSETDESC Proceed?\nCONFIRM\nRESET\nCONFIRM\nCONFIRM --one-button\nMESSAGE\n",
    );
    assert!(reply.ends_with("OK\nOK\nERR 83886179 Operation cancelled <Pinentry>\nOK\nOK\n"));
}

#[test]
fn failed_save_explains_the_error_and_uses_the_passphrase_once() {
    let home = Home::new();
    fs::create_dir(home.record()).unwrap();
    let reply = home.run("SETDESC remember\nGETPIN");
    assert_eq!(reply.matches("D offered").count(), 1);
    assert!(!reply.contains("PASSWORD_FROM_CACHE"));
    let notice = prompt::NOTICE.take();
    assert!(notice.starts_with("Could not save with Windows Hello.\n\n"));
    assert!(notice.ends_with("Using the passphrase once."));
    assert!(!notice.contains("offered"));
}

#[test]
fn opt_in_and_cache_rejection() {
    let home = Home::new();
    assert!(home.run("GETPIN").contains("D offered"));
    assert!(!home.record().exists());
    let reply = home.run("SETDESC remember\nGETPIN\nGETPIN");
    assert!(reply.contains("D offered\nOK\nS PASSWORD_FROM_CACHE\nD cached"));
    let reply = home.run("GETPIN\nSETERROR Wrong\nGETPIN\nGETPIN");
    assert_eq!(reply.matches("D cached").count(), 1);
    assert!(!home.record().exists());
}

#[test]
fn skip_once_and_keep_unrelated_entry() {
    let home = Home::new();
    fs::write(home.record(), "record").unwrap();
    let reply = home.run("SETERROR Retry\nGETPIN\nSETERROR Wrong\nGETPIN\nGETPIN");
    assert_eq!(reply.matches("D offered").count(), 2);
    assert!(reply.contains("S PASSWORD_FROM_CACHE\nD cached"));
}

#[test]
fn clear_key_reset_card_and_unavailable_authenticator_disable_remember() {
    let home = Home::new();
    for setup in [
        "SETKEYINFO --clear",
        "RESET",
        "SETPROMPT PIN:",
        "SETKEYINFO s/invalid",
        "SETKEYINFO n/../bad",
    ] {
        assert!(home.run(&format!("{setup}\nGETPIN")).contains("D typed"));
    }
    let card = format!("SETDESC Unlock smart card\nSETKEYINFO n/{GRIP}\nGETPIN");
    assert!(home.run(&card).contains("D typed"));
    let no_permission = format!("SETKEYINFO n/{GRIP}\nGETPIN");
    assert!(run(no_permission.as_bytes(), 1252, Some(&home.0)).contains("D typed"));
    hello::AVAILABLE.set(false);
    assert!(home.run("GETPIN").contains("D typed"));
    hello::AVAILABLE.set(true);
}

#[test]
fn cancellation_is_not_a_cache_miss() {
    let home = Home::new();
    fs::write(home.record(), "cancel").unwrap();
    assert!(home.run("GETPIN").contains("ERR 83886179"));
    fs::write(home.record(), "broken").unwrap();
    assert!(home.run("GETPIN").contains("D offered"));
}

#[test]
fn rejected_keyinfo_drops_the_old_selection() {
    let home = Home::new();
    fs::write(home.record(), "record").unwrap();
    let reply = home.run("SETKEYINFO bad key\nGETPIN");
    assert!(reply.contains("ERR 67109144") && reply.contains("D typed"));
    assert!(!reply.contains("D cached"));
}

#[test]
fn concurrent_sessions_do_not_share_prompts_or_cache_permissions() {
    let home = Home::new();
    fs::write(home.record(), "record").unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| assert!(home.run("GETPIN").contains("D cached")));
        scope.spawn(|| {
            let input = format!("SETKEYINFO n/{GRIP}\nSETDESC echo\nSETPROMPT Separate\nGETPIN");
            let reply = run(input.as_bytes(), 1252, Some(&home.0));
            assert!(reply.ends_with("D Separate\nOK\n"));
        });
    });
}

#[test]
fn clearing_one_home_preserves_the_other_and_unrelated_keys() {
    let home = Home::new();
    let second = home.0.join("other");
    fs::create_dir_all(second.join(APP)).unwrap();
    let other = second.join(APP).join(GRIP);
    let unrelated = home.0.join(APP).join("A".repeat(40));
    for path in [home.record(), other.clone(), unrelated.clone()] {
        fs::write(path, "record").unwrap();
    }
    home.run(&format!("CLEARPASSPHRASE {GRIP}"));
    assert!(!home.record().exists() && other.exists() && unrelated.exists());
}

#[test]
fn real_binary_isolates_gnupghome_and_clears_only_the_selected_record() {
    let home = Home::new();
    let app = "net.datarose.gnupg-pinentry-for-windows-hello";
    let primary = home.0.join(app);
    let fallback = home.0.join("gnupg").join(app);
    for path in [&primary, &fallback] {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join(GRIP), "record").unwrap();
    }
    for explicit in [true, false] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pfw"));
        cmd.env_remove("GNUPGHOME").env("APPDATA", &home.0);
        if explicit {
            cmd.env("GNUPGHOME", &home.0);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "SETDESC café\nCLEARPASSPHRASE n/{}\nGETINFO ttyinfo\nBYE",
            GRIP.to_lowercase()
        )
        .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(
            String::from_utf8(out.stdout)
                .unwrap()
                .contains("D CONOUT$ w32")
        );
        assert!(!primary.join(GRIP).exists());
        assert_eq!(fallback.join(GRIP).exists(), explicit);
    }
}
