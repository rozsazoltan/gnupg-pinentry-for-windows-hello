use crate::session;
use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum KeyType {
    #[default]
    Ed25519Encrypt,
    Ed25519,
    Rsa3072Encrypt,
    Rsa3072,
    Rsa4096Encrypt,
    Rsa4096,
}

impl KeyType {
    const ALL: [Self; 6] = [
        Self::Ed25519Encrypt,
        Self::Ed25519,
        Self::Rsa3072Encrypt,
        Self::Rsa3072,
        Self::Rsa4096Encrypt,
        Self::Rsa4096,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ed25519Encrypt => "Ed25519 + cv25519 encryption · ~128-bit",
            Self::Ed25519 => "Ed25519 signing · ~128-bit",
            Self::Rsa3072Encrypt => "RSA 3072 + RSA encryption · ~128-bit",
            Self::Rsa3072 => "RSA 3072 signing · ~128-bit",
            Self::Rsa4096Encrypt => "RSA 4096 + RSA encryption · ~140-bit",
            Self::Rsa4096 => "RSA 4096 signing · ~140-bit",
        }
    }

    pub(crate) fn info(self) -> [&'static str; 4] {
        match self {
            Self::Ed25519Encrypt => [
                "Introduced: Ed25519 + cv25519 in GnuPG 2.1 (2014)",
                "Strength: ~128-bit (comparable to RSA 3072); fast and compact",
                "Recommended: yes, default; older tools may lack Ed25519 support",
                "Subkey: cv25519 encryption for messages and files",
            ],
            Self::Ed25519 => [
                "Introduced: Ed25519 in GnuPG 2.1 (2014)",
                "Strength: ~128-bit (comparable to RSA 3072); fast and compact",
                "Recommended: yes for signing-only; older tools may lack Ed25519 support",
                "Subkey: none (signing and certification only)",
            ],
            Self::Rsa3072Encrypt => [
                "Introduced: RSA (1977), used by PGP and GnuPG from the start",
                "Strength: ~128-bit; slower and larger than Ed25519",
                "Recommended: yes when old tools or smartcards need RSA",
                "Subkey: RSA 3072 encryption for messages and files",
            ],
            Self::Rsa3072 => [
                "Introduced: RSA (1977), used by PGP and GnuPG from the start",
                "Strength: ~128-bit; slower and larger than Ed25519",
                "Recommended: yes when old tools or smartcards need RSA",
                "Subkey: none (signing and certification only)",
            ],
            Self::Rsa4096Encrypt => [
                "Introduced: RSA (1977), used by PGP and GnuPG from the start",
                "Strength: ~140-bit; slowest and largest option",
                "Recommended: only if a policy requires RSA 4096",
                "Subkey: RSA 4096 encryption for messages and files",
            ],
            Self::Rsa4096 => [
                "Introduced: RSA (1977), used by PGP and GnuPG from the start",
                "Strength: ~140-bit; slowest and largest option",
                "Recommended: only if a policy requires RSA 4096",
                "Subkey: none (signing and certification only)",
            ],
        }
    }

    pub(crate) fn next(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + 1) % Self::ALL.len()]
    }

    pub(crate) fn previous(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretKey {
    pub(crate) fingerprint: String,
    pub(crate) primary_fingerprint: String,
    pub(crate) key_id: String,
    pub(crate) grip: String,
    pub(crate) uid: String,
    pub(crate) algorithm: String,
    pub(crate) capabilities: String,
    pub(crate) primary: bool,
}

impl SecretKey {
    pub(crate) fn can_sign(&self) -> bool {
        self.capabilities.contains('s')
    }

    pub(crate) fn usage(&self) -> String {
        let mut roles = Vec::new();
        for (flag, role) in [
            ('s', "sign"),
            ('e', "encrypt"),
            ('c', "certify"),
            ('a', "auth"),
        ] {
            if self.capabilities.contains(flag) {
                roles.push(role);
            }
        }
        let kind = if self.primary { "primary" } else { "subkey" };
        if roles.is_empty() {
            kind.to_owned()
        } else {
            format!("{kind} · {}", roles.join("+"))
        }
    }
}

#[derive(Debug, Default)]
struct KeyBuilder {
    primary: bool,
    key_id: String,
    capabilities: String,
    algorithm: String,
    fingerprint: Option<String>,
    grip: Option<String>,
    uid: Option<String>,
}

fn flush_key(
    pending: &mut Option<KeyBuilder>,
    keys: &mut Vec<SecretKey>,
    primary_uid: &mut Option<String>,
    primary_fingerprint: &mut Option<String>,
) {
    let Some(key) = pending.take() else {
        return;
    };
    let (Some(fingerprint), Some(grip)) = (key.fingerprint, key.grip) else {
        return;
    };
    let primary_fingerprint = if key.primary {
        if primary_fingerprint.is_none() {
            *primary_fingerprint = Some(fingerprint.clone());
        }
        if primary_uid.is_none()
            && let Some(uid) = key.uid.as_deref().filter(|uid| !uid.is_empty())
        {
            *primary_uid = Some(uid.to_owned());
        }
        fingerprint.clone()
    } else {
        let Some(primary) = primary_fingerprint.clone() else {
            return;
        };
        primary
    };
    let uid = if key.primary {
        key.uid.unwrap_or_default()
    } else {
        primary_uid.clone().unwrap_or_default()
    };
    keys.push(SecretKey {
        fingerprint,
        primary_fingerprint,
        key_id: key.key_id,
        grip,
        uid,
        algorithm: key.algorithm,
        capabilities: key.capabilities,
        primary: key.primary,
    });
}

pub(crate) fn parse_colon_listing(text: &[u8]) -> Vec<SecretKey> {
    parse_colon_listing_with_codepage(text, 0)
}

fn parse_colon_listing_with_codepage(text: &[u8], codepage: u32) -> Vec<SecretKey> {
    const SEC: &[u8] = b"sec";
    const SSB: &[u8] = b"ssb";
    const FPR: &[u8] = b"fpr";
    const GRP: &[u8] = b"grp";
    const UID: &[u8] = b"uid";
    let mut keys = Vec::new();
    let mut pending = None;
    let mut primary_uid = None;
    let mut primary_fingerprint = None;
    for line in text.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let fields: Vec<&[u8]> = line.split(|&byte| byte == b':').collect();
        let kind = fields.first().copied().unwrap_or(&[]);
        if kind == SEC || kind == SSB {
            flush_key(
                &mut pending,
                &mut keys,
                &mut primary_uid,
                &mut primary_fingerprint,
            );
            let key_id = text_field(&fields, 4).unwrap_or_default();
            let capabilities = text_field(&fields, 11).unwrap_or_default();
            let algorithm = text_field(&fields, 16).unwrap_or_default();
            if key_id.is_empty() || capabilities.is_empty() {
                continue;
            }
            pending = Some(KeyBuilder {
                primary: kind == SEC,
                key_id: key_id.to_ascii_uppercase(),
                capabilities: capabilities.to_owned(),
                algorithm: algorithm.to_owned(),
                ..Default::default()
            });
        } else if kind == FPR
            && let Some(key) = pending.as_mut()
            && key.fingerprint.is_none()
            && let Some(value) = text_field(&fields, 9)
            && is_fingerprint(value)
        {
            key.fingerprint = Some(value.to_ascii_uppercase());
        } else if kind == GRP
            && let Some(key) = pending.as_mut()
            && key.grip.is_none()
            && let Some(value) = text_field(&fields, 9)
            && session::valid_grip(value)
        {
            key.grip = Some(value.to_ascii_uppercase());
        } else if kind == UID
            && let Some(key) = pending.as_mut()
            && key.primary
            && key.uid.is_none()
            && let Some(value) = fields.get(9).copied()
        {
            let decoded = decode_uid(value, codepage);
            if !decoded.is_empty() {
                key.uid = Some(decoded);
            }
        }
    }
    flush_key(
        &mut pending,
        &mut keys,
        &mut primary_uid,
        &mut primary_fingerprint,
    );
    keys
}

fn text_field<'a>(fields: &[&'a [u8]], index: usize) -> Option<&'a str> {
    std::str::from_utf8(fields.get(index).copied()?).ok()
}

fn decode_uid(field: &[u8], codepage: u32) -> String {
    let mut decoded = Vec::with_capacity(field.len());
    let mut index = 0;
    while index < field.len() {
        if field[index] == b'\\'
            && index + 3 < field.len()
            && field[index + 1] == b'x'
            && let (Some(high), Some(low)) =
                (hex_value(field[index + 2]), hex_value(field[index + 3]))
        {
            decoded.push(high * 16 + low);
            index += 4;
        } else {
            decoded.push(field[index]);
            index += 1;
        }
    }
    let text = session::decode_bytes(&decoded, codepage)
        .unwrap_or_else(|| String::from_utf8_lossy(&decoded).into_owned());
    session::description(&text)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_fingerprint(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_msys_home(output: &str) -> bool {
    let bytes = output.trim().as_bytes();
    bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b'/'
}

fn command_home(msys_style: bool, home: &Path) -> String {
    let raw = home.to_string_lossy();
    if msys_style {
        let normalized = raw.replace('\\', "/");
        let bytes = normalized.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/'
        {
            return format!(
                "/{}{}",
                (bytes[0] as char).to_ascii_lowercase(),
                &normalized[2..]
            );
        }
        normalized
    } else {
        raw.replace('/', "\\")
    }
}

fn command_failure(program: &str, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    if stderr.is_empty() {
        format!("{program} failed ({})", output.status)
    } else {
        format!("{program} failed: {stderr}")
    }
}

pub(crate) struct Gpg {
    homedir: String,
}

impl Gpg {
    pub(crate) fn new(home: &Path) -> Result<Self, String> {
        if !home.is_absolute() {
            return Err("Expected a local absolute GnuPG home".into());
        }
        let probe = Command::new("gpgconf")
            .args(["--list-dirs", "homedir"])
            .stdin(Stdio::null())
            .output()
            .map_err(|error| {
                format!(
                    "Cannot run gpgconf: {error}. Install GnuPG or Git for Windows and add it to PATH."
                )
            })?;
        if !probe.status.success() {
            return Err(command_failure("gpgconf --list-dirs homedir", &probe));
        }
        let msys_style = is_msys_home(&String::from_utf8_lossy(&probe.stdout));
        Ok(Self {
            homedir: command_home(msys_style, home),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            homedir: "/d/test".into(),
        }
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command.arg("--homedir").arg(&self.homedir);
        command.stdin(Stdio::null());
        command
    }

    fn run_gpg(&self, args: &[&str]) -> Result<Output, String> {
        let output = self
            .command("gpg")
            .args(args)
            .output()
            .map_err(|error| format!("Cannot run gpg: {error}"))?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(command_failure("gpg", &output))
        }
    }

    fn run_gpg_with_input(&self, args: &[&str], input: &str) -> Result<Output, String> {
        let mut child = self
            .command("gpg")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("Cannot run gpg: {error}"))?;
        let written = match child.stdin.take() {
            Some(mut stdin) => stdin.write_all(input.as_bytes()),
            None => Ok(()),
        };
        let output = child
            .wait_with_output()
            .map_err(|error| format!("Cannot run gpg: {error}"))?;
        if output.status.success() {
            written.map_err(|error| format!("Cannot send GPG key parameters: {error}"))?;
            Ok(output)
        } else {
            Err(command_failure("gpg", &output))
        }
    }

    pub(crate) fn list_keys(&self) -> Result<Vec<SecretKey>, String> {
        let output = self.run_gpg(&[
            "--no-options",
            "--batch",
            "--with-colons",
            "--list-secret-keys",
            "--with-keygrip",
        ])?;
        Ok(parse_colon_listing(&output.stdout))
    }

    pub(crate) fn export_public_key(&self, primary_fingerprint: &str) -> Result<String, String> {
        let fingerprint = primary_fingerprint.to_ascii_uppercase();
        if !is_fingerprint(&fingerprint) {
            return Err("Invalid GPG fingerprint.".into());
        }
        let output = self.run_gpg(&[
            "--no-options",
            "--batch",
            "--armor",
            "--export",
            &fingerprint,
        ])?;
        let key = String::from_utf8(output.stdout)
            .map_err(|_| "gpg exported a non-UTF-8 public key.".to_owned())?;
        if !key.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            || !key
                .trim_end()
                .ends_with("-----END PGP PUBLIC KEY BLOCK-----")
        {
            return Err("gpg did not return a public key for this fingerprint.".into());
        }
        Ok(key)
    }

    pub(crate) fn kill_agent(&self) -> Result<(), String> {
        let output = self
            .command("gpgconf")
            .args(["--kill", "gpg-agent"])
            .output()
            .map_err(|error| format!("Cannot run gpgconf: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_failure("gpgconf --kill gpg-agent", &output))
        }
    }

    pub(crate) fn create_key(
        &self,
        name: &str,
        email: &str,
        expiry: &str,
        key_type: KeyType,
    ) -> Result<(), String> {
        let name = validate_name(name)?;
        let email = validate_email(email)?;
        let expiry = validate_expiry(expiry)?;
        let parameters = key_parameters(name, email, expiry, key_type);
        self.kill_agent()?;
        let result = self.run_gpg_with_input(
            &[
                "--no-options",
                "--batch",
                "--pinentry-mode",
                "ask",
                "--generate-key",
                "-",
            ],
            &parameters,
        );
        let _ = self.kill_agent();
        result.map(|_| ()).map_err(|error| {
            if error.contains("Bad passphrase") || error.contains("Not confirmed") {
                format!(
                    "{error}\nPassphrase rejected. Use at least 8 characters including a digit or symbol, and enter the same passphrase twice."
                )
            } else {
                error
            }
        })
    }

    pub(crate) fn sign_test(&self, fingerprint: &str) -> Result<(), String> {
        let fingerprint = fingerprint.to_ascii_uppercase();
        if !is_fingerprint(&fingerprint) {
            return Err("Invalid GPG fingerprint.".into());
        }
        self.kill_agent()?;
        let user = format!("{fingerprint}!");
        let result = self.run_gpg(&[
            "--no-options",
            "--batch",
            "--yes",
            "--pinentry-mode",
            "ask",
            "--local-user",
            &user,
            "--detach-sign",
        ]);
        let _ = self.kill_agent();
        result.map(|_| ())
    }

    pub(crate) fn delete_key(&self, primary_fingerprint: &str) -> Result<(), String> {
        let fingerprint = primary_fingerprint.to_ascii_uppercase();
        if !is_fingerprint(&fingerprint) {
            return Err("Invalid GPG fingerprint.".into());
        }
        self.kill_agent()?;
        let result = self.run_gpg(&[
            "--no-options",
            "--batch",
            "--yes",
            "--delete-secret-and-public-keys",
            &fingerprint,
        ]);
        let _ = self.kill_agent();
        result.map(|_| ())
    }
}

pub(crate) fn validate_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Enter a name for the GPG key.".into());
    }
    if name.chars().count() > 200 {
        return Err("The name must be at most 200 characters.".into());
    }
    if name.chars().any(char::is_control) {
        return Err("The name cannot contain control characters.".into());
    }
    Ok(name)
}

pub(crate) fn validate_email(email: &str) -> Result<&str, String> {
    let email = email.trim();
    if email.is_empty() {
        return Err("Enter an email address for the GPG key.".into());
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err("Enter an email address such as name@example.com.".into());
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || email.chars().count() > 254
        || email.contains(['<', '>', ':'])
        || email
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("Enter an email address such as name@example.com.".into());
    }
    Ok(email)
}

pub(crate) fn validate_expiry(expiry: &str) -> Result<&str, String> {
    let expiry = expiry.trim();
    if expiry.is_empty()
        || expiry.starts_with('-')
        || !expiry
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err("Enter an expiry such as 1y, 6m, 2027-12-31 or 0.".into());
    }
    Ok(expiry)
}

fn key_parameters(name: &str, email: &str, expiry: &str, key_type: KeyType) -> String {
    let mut parameters = match key_type {
        KeyType::Ed25519Encrypt => {
            "Key-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: sign,cert\nSubkey-Type: ecdh\nSubkey-Curve: cv25519\nSubkey-Usage: encrypt\n"
        }
        KeyType::Ed25519 => "Key-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: sign,cert\n",
        KeyType::Rsa3072Encrypt => {
            "Key-Type: RSA\nKey-Length: 3072\nKey-Usage: sign,cert\nSubkey-Type: RSA\nSubkey-Length: 3072\nSubkey-Usage: encrypt\n"
        }
        KeyType::Rsa3072 => "Key-Type: RSA\nKey-Length: 3072\nKey-Usage: sign,cert\n",
        KeyType::Rsa4096Encrypt => {
            "Key-Type: RSA\nKey-Length: 4096\nKey-Usage: sign,cert\nSubkey-Type: RSA\nSubkey-Length: 4096\nSubkey-Usage: encrypt\n"
        }
        KeyType::Rsa4096 => "Key-Type: RSA\nKey-Length: 4096\nKey-Usage: sign,cert\n",
    }
    .to_owned();
    parameters.push_str("Name-Real: ");
    parameters.push_str(name.trim());
    parameters.push('\n');
    parameters.push_str("Name-Email: ");
    parameters.push_str(email.trim());
    parameters.push('\n');
    parameters.push_str("Expire-Date: ");
    parameters.push_str(expiry.trim());
    parameters.push_str("\n%commit\n");
    parameters
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "\
tru::1:1798327584:1798413984:3:1:5
sec:u:255:22:05DE5424D03A0168:1798327062:1798413462::u:::scSC:::+::ed25519:::0:
fpr:::::::::9F07D96785954FEA170E7BCF05DE5424D03A0168:
grp:::::::::71201EB325359DE52EE9E0EC12E3B01FF9806AAC:
uid:u::::1798327062::2090B5E13DE7A1949F7CCEA92E8402144259B237::Kovács Ágnes (teszt) <agnes@example.invalid>::::::::::0:
ssb:u:255:22:30AE81D623453B8C:1798327062:1798413462:::::s:::+::ed25519:::0:
fpr:::::::::1F2F5E67C1D24D2E0A5B6C7D30AE81D623453B8C:
grp:::::::::AABBCCDDEEFF00112233445566778899AABBCCDD:
ssb:u:255:22:8124C9D91C78423A:1798327062:1798413462:::::e:::+::cv25519:::0:
fpr:::::::::2233445566778899AABBCCDDEEFF001122334455:
grp:::::::::0123456789ABCDEF0123456789ABCDEF01234567:
sec:u:255:22:1111222233334444:1700000000:1800000000::u:::cESC:::+::ed25519:::0:
fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:
grp:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:
uid:u::::1700000000::0000000000000000000000000000000000000000::Cert\\x3a 100% \\x5c only <cert@example.invalid>::::::::::0:
";

    #[test]
    fn parses_colon_keys_subkeys_and_escapes() {
        let keys = parse_colon_listing(LISTING.as_bytes());
        assert_eq!(keys.len(), 4);
        let primary = &keys[0];
        assert_eq!(primary.key_id, "05DE5424D03A0168");
        assert_eq!(
            primary.fingerprint,
            "9F07D96785954FEA170E7BCF05DE5424D03A0168"
        );
        assert_eq!(primary.grip, "71201EB325359DE52EE9E0EC12E3B01FF9806AAC");
        assert_eq!(primary.uid, "Kovács Ágnes (teszt) <agnes@example.invalid>");
        assert_eq!(primary.algorithm, "ed25519");
        assert!(primary.primary && primary.can_sign());
        assert_eq!(primary.usage(), "primary · sign+certify");

        let signing = &keys[1];
        assert_eq!(
            signing.fingerprint,
            "1F2F5E67C1D24D2E0A5B6C7D30AE81D623453B8C"
        );
        assert_eq!(signing.primary_fingerprint, primary.fingerprint);
        assert_eq!(signing.uid, primary.uid);
        assert!(signing.can_sign());
        assert!(!signing.primary);
        assert_eq!(signing.usage(), "subkey · sign");

        let encryption = &keys[2];
        assert_eq!(encryption.primary_fingerprint, primary.fingerprint);
        assert!(!encryption.can_sign());
        assert_eq!(encryption.usage(), "subkey · encrypt");

        let cert_only = &keys[3];
        assert!(!cert_only.can_sign());
        assert_eq!(cert_only.usage(), "primary · certify");
        assert_eq!(cert_only.uid, "Cert: 100% \\ only <cert@example.invalid>");
    }

    #[test]
    fn ignores_malformed_or_incomplete_records() {
        let text = "\
sec:u:255:22::0:0::u:::scSC:::+::ed25519:::0:
fpr:::::::::BAD:
grp:::::::::NOTAGRIP:
uid:u::::0::0000000000000000000000000000000000000000::Missing Key::::::::::0:
ssb:u:255:22:8124C9D91C78423A:0:0:::::s:::+::ed25519:::0:
fpr:::::::::2233445566778899AABBCCDDEEFF001122334455:
grp:::::::::0123456789ABCDEF0123456789ABCDEF01234567:
";
        assert!(parse_colon_listing(text.as_bytes()).is_empty());
        assert!(parse_colon_listing(b"").is_empty());
    }

    #[test]
    fn repairs_mojibake_and_native_encoded_uids() {
        assert_eq!(
            decode_uid(b"R\xc3\x83\xc2\xb3zsa Zolt\xc3\x83\xc2\xa1n", 0),
            "Rózsa Zoltán"
        );
        assert_eq!(decode_uid(b"R\xc3\xb3zsa Zolt\xc3\xa1n", 0), "Rózsa Zoltán");
        assert_eq!(decode_uid(b"R\\xc3\\x83\\xc2\\xb3zsa", 0), "Rózsa");
        assert_eq!(decode_uid(b"R\xf3zsa Zolt\xe1n", 1252), "Rózsa Zoltán");
        assert_eq!(decode_uid(b"\\xf5", 1250), "ő");
        let listing = b"sec:u:255:22:382BA3364F166FBC:0:0::u:::scESC:::+::ed25519:::0:
fpr:::::::::37D1CF1F1DB72035C923FA08382BA3364F166FBC:
grp:::::::::35E65A6B389630F3BDC0F3125C2C0926AE9E1F20:
uid:u::::0::49FA42C47FEC19BE3C26F48EC7B9500FEF854A73::R\xf3zsa Zolt\xe1n <teszt@example.invalid>::::::::::0:
";
        let keys = parse_colon_listing_with_codepage(listing, 1252);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].uid, "Rózsa Zoltán <teszt@example.invalid>");
    }

    #[test]
    fn converts_gpg_home_style_and_detects_msys_prefix() {
        assert!(is_msys_home("/d/dev/.gnupg\n"));
        assert!(!is_msys_home("D:\\dev\\.gnupg\n"));
        assert!(!is_msys_home("/dev/gnupg\n"));

        assert_eq!(
            command_home(true, Path::new("D:\\dev\\.gnupg")),
            "/d/dev/.gnupg"
        );
        assert_eq!(
            command_home(true, Path::new("D:/dev/.gnupg")),
            "/d/dev/.gnupg"
        );
        assert_eq!(
            command_home(true, Path::new("/d/dev/.gnupg")),
            "/d/dev/.gnupg"
        );
        assert_eq!(
            command_home(false, Path::new("D:/dev/.gnupg")),
            "D:\\dev\\.gnupg"
        );
    }

    #[test]
    fn validates_name_email_expiry_and_fingerprint() {
        assert_eq!(validate_name("  Teszt Elek ").unwrap(), "Teszt Elek");
        assert!(validate_name("").is_err());
        assert!(validate_name("bad\nline").is_err());
        assert!(validate_name(&"x".repeat(201)).is_err());
        assert_eq!(
            validate_email("  teszt@example.invalid ").unwrap(),
            "teszt@example.invalid"
        );
        assert!(validate_email("").is_err());
        assert!(validate_email("no-at-sign").is_err());
        assert!(validate_email("a@b@c").is_err());
        assert!(validate_email("bad email@example.invalid").is_err());
        assert!(validate_email("bad<tag>@example.invalid").is_err());
        assert!(validate_name("Teszt\nElek").is_err());
        assert_eq!(validate_expiry("1y").unwrap(), "1y");
        assert_eq!(validate_expiry("2027-12-31").unwrap(), "2027-12-31");
        assert!(validate_expiry("").is_err());
        assert!(validate_expiry("-1y").is_err());
        assert!(validate_expiry("next year").is_err());
        assert!(is_fingerprint(&"A".repeat(40)));
        assert!(is_fingerprint(&"a".repeat(64)));
        assert!(!is_fingerprint(&"A".repeat(39)));
        assert!(!is_fingerprint(&"G".repeat(40)));
    }

    #[test]
    fn export_rejects_invalid_fingerprint() {
        let gpg = Gpg::for_test();
        assert_eq!(
            gpg.export_public_key("not-a-fingerprint").unwrap_err(),
            "Invalid GPG fingerprint."
        );
    }

    #[test]
    fn builds_key_parameters_and_cycles_key_types() {
        assert_eq!(
            key_parameters(
                "Rózsa Zoltán",
                "z@example.invalid",
                "1y",
                KeyType::Ed25519Encrypt
            ),
            "Key-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: sign,cert\nSubkey-Type: ecdh\nSubkey-Curve: cv25519\nSubkey-Usage: encrypt\nName-Real: Rózsa Zoltán\nName-Email: z@example.invalid\nExpire-Date: 1y\n%commit\n"
        );
        let rsa_signing =
            key_parameters("Teszt Elek", "teszt@example.invalid", "0", KeyType::Rsa3072);
        assert!(rsa_signing.starts_with("Key-Type: RSA\nKey-Length: 3072\n"));
        assert!(rsa_signing.contains("Name-Real: Teszt Elek\nName-Email: teszt@example.invalid\n"));
        assert!(!rsa_signing.contains("Subkey-Type:"));
        assert!(rsa_signing.ends_with("Expire-Date: 0\n%commit\n"));
        assert!(rsa_signing.find("Key-Type").unwrap() < rsa_signing.find("Name-Real").unwrap());
        let rsa_encrypt = key_parameters(
            "Teszt Elek",
            "teszt@example.invalid",
            "6m",
            KeyType::Rsa4096Encrypt,
        );
        assert!(rsa_encrypt.contains("Key-Length: 4096"));
        assert!(
            rsa_encrypt.contains("Subkey-Type: RSA\nSubkey-Length: 4096\nSubkey-Usage: encrypt\n")
        );

        assert_eq!(KeyType::default(), KeyType::Ed25519Encrypt);
        assert_eq!(KeyType::Ed25519Encrypt.next(), KeyType::Ed25519);
        assert_eq!(KeyType::Ed25519Encrypt.previous(), KeyType::Rsa4096);
        assert_eq!(KeyType::Rsa4096.next(), KeyType::Ed25519Encrypt);
        assert!(KeyType::Rsa4096.label().contains("~140-bit"));
        assert!(KeyType::Ed25519Encrypt.info()[2].contains("default"));
        assert!(KeyType::Rsa4096.info()[1].contains("140-bit"));
        assert!(KeyType::Ed25519.info()[3].contains("none"));
    }

    struct Cleanup {
        gpg: Gpg,
        dir: std::path::PathBuf,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.gpg.kill_agent();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    #[ignore = "requires GnuPG on PATH and uses a temporary keyring"]
    fn live_helper_roundtrip() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!("g{:07x}", std::process::id() & 0x0fff_ffff));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("gpg-agent.conf"),
            "extra-socket none\nbrowser-socket none\n",
        )
        .unwrap();
        let gpg = Gpg::new(&dir).unwrap();
        let cleanup = Cleanup {
            gpg,
            dir: dir.clone(),
        };
        let gpg = &cleanup.gpg;
        let generated = gpg
            .command("gpg")
            .args([
                "--no-options",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "PFW TUI test <tui-test@example.invalid>",
                "ed25519",
                "sign",
                "1d",
            ])
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "generate failed: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let keys = gpg.list_keys().unwrap();
        let key = keys
            .iter()
            .find(|key| key.uid.contains("PFW TUI test"))
            .expect("generated key missing");
        assert!(key.primary && key.can_sign());
        assert_eq!(key.grip.len(), 40);
        gpg.sign_test(&key.fingerprint).unwrap();
        gpg.delete_key(&key.primary_fingerprint).unwrap();
        assert!(gpg.list_keys().unwrap().is_empty());
    }
}
