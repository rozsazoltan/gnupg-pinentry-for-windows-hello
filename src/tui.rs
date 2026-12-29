use crate::{
    gpg::{Gpg, KeyType, validate_email, validate_expiry, validate_name},
    hello, manage, session,
};
use ratatui::{
    DefaultTerminal, Frame,
    crossterm::{
        cursor::Show,
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute,
    },
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap},
};
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const RECOMMENDED_ICON: &str = "\u{f005}";

const HELP: &str = "\
pfw tui shows your secret GnuPG keys and the local Windows Hello association for each keygrip.

a / Enter  Associate the selected signing key. pfw clears the gpg-agent cache, then gpg runs a test signature. Enter your GPG passphrase in the pfw prompt, select Remember, and approve Windows Hello. The saved record is bound to this keygrip and device.

f  Forget the saved passphrase record. The Windows Hello key stays and is reused when you associate the key again.

x  Remove the saved record and its Windows Hello key. This also removes an unused Windows Hello key when no record exists.

n  Create a new GPG key. Enter Name and Email separately, choose a key type from the visible list (←/→ or Space), and choose an expiry preset or Custom expiry. The Name field lists user.name values configured in Git; press ←/→ to pick one or choose Custom to type a custom name. The Email field lists user.email addresses configured in Git; press ←/→ to pick one, or type a custom address. The default key type is marked with a star as recommended. GPG asks for a new passphrase and confirmation; new passphrases need at least 8 characters and a digit or symbol. If a passphrase is rejected or the entries differ, the prompt closes with an error; press r in the error dialog to retry the same key. The new key starts without a saved record; select it and press a/Enter to associate Windows Hello.

d  Delete the selected GPG primary key and all its subkeys. Available only on the primary key row; subkeys cannot be deleted on their own. You must type its 16-character primary key ID to confirm.

p  Publish the selected GPG key to GitHub or GitLab. Shows the Git signing config commands, copies the public key to the clipboard, opens the service GPG settings page, and can upload to GitHub with gh gpg-key add. Works for existing and newly created keys. The service list warns when the key email is a no-reply address that service cannot verify.

r  Reload keys from gpg and records from disk. In an action error dialog, r retries the failed create or associate action.   Esc  Close a dialog.   q  Quit.

The footer shows only actions available for the selected key.

Use the same GNUPGHOME as GnuPG and leave pinentry-program pointing at pfw.exe so Remember prompts can save records. Normal Git signing needs no open TUI.";

fn active_style() -> Style {
    Style::default()
        .fg(Color::Green)
        .add_modifier(Modifier::BOLD)
}

fn inactive_style() -> Style {
    Style::default().fg(Color::DarkGray)
}

fn option_style() -> Style {
    Style::default().fg(Color::Blue)
}

fn option_key_style() -> Style {
    option_style().add_modifier(Modifier::BOLD)
}

fn detail_label_style() -> Style {
    option_key_style()
}

fn selected_style() -> Style {
    Style::default().fg(Color::White).bg(Color::Blue)
}

fn error_style() -> Style {
    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
}

fn warning_style() -> Style {
    Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD)
}

fn value_style() -> Style {
    Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD)
}

fn body_style() -> Style {
    Style::default().fg(Color::White)
}

fn modal_label_style() -> Style {
    Style::default()
        .fg(Color::Magenta)
        .add_modifier(Modifier::BOLD)
}

fn modal_focus_style() -> Style {
    Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD)
}

fn modal_hint_style() -> Style {
    Style::default().fg(Color::Gray)
}

fn field_label_style(focused: bool) -> Style {
    if focused {
        modal_focus_style()
    } else {
        modal_label_style()
    }
}

fn style_modal_body(body: &str, mode: &Mode) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut first_content = true;
    for line in body.lines() {
        if line.is_empty() {
            lines.push(Line::default());
            continue;
        }
        if first_content {
            first_content = false;
            let styled = match mode {
                Mode::Confirm { .. } => Line::from(line.to_owned()).style(warning_style()),
                Mode::InputConfirm { .. } => Line::from(line.to_owned()).style(error_style()),
                _ => style_modal_line(line, mode),
            };
            lines.push(styled);
        } else {
            lines.push(style_modal_line(line, mode));
        }
    }
    if lines.is_empty() {
        lines.push(Line::default());
    }
    lines
}

fn style_modal_line(line: &str, mode: &Mode) -> Line<'static> {
    let trimmed = line.trim_start();
    if let Some(value) = line.strip_prefix("> ") {
        let has_cursor = value.ends_with('_');
        let text = if has_cursor {
            &value[..value.len() - 1]
        } else {
            value
        };
        let mut spans = vec![
            Span::styled("> ", modal_focus_style()),
            Span::styled(text.to_owned(), value_style()),
        ];
        if has_cursor {
            spans.push(Span::styled("_", modal_focus_style()));
        }
        return Line::from(spans);
    }
    if trimmed.starts_with("Error:")
        || trimmed.starts_with("Key ID does not match")
        || trimmed.contains("cannot be undone")
    {
        return Line::from(line.to_owned()).style(error_style());
    }
    if trimmed.starts_with("WARNING:") || trimmed.starts_with("Warning:") {
        return Line::from(line.to_owned()).style(warning_style());
    }
    if matches!(mode, Mode::Help)
        && let Some(index) = line.find("  ")
    {
        let (key, rest) = line.split_at(index);
        if key
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphabetic())
            && key.len() <= 24
        {
            return Line::from(vec![
                Span::styled(format!("{key}  "), modal_label_style()),
                Span::styled(rest.trim_start().to_owned(), body_style()),
            ]);
        }
    }
    if trimmed.starts_with("Enter:")
        || trimmed.contains("Esc")
        || trimmed.contains("Backspace:")
        || trimmed.contains("Tab")
        || trimmed.contains("r: retry")
        || trimmed.contains("Enter / Esc")
        || trimmed.starts_with("Enter or y")
    {
        return Line::from(line.to_owned()).style(modal_hint_style());
    }
    if trimmed.ends_with(':') && !trimmed.contains(": ") {
        return Line::from(line.to_owned()).style(modal_label_style());
    }
    if let Some((label, value)) = line.split_once(": ") {
        return Line::from(vec![
            Span::styled(format!("{label}: "), modal_label_style()),
            Span::styled(value.to_owned(), value_style()),
        ]);
    }
    Line::from(line.to_owned()).style(body_style())
}

fn style_publish_guide_line(line: &str) -> Line<'static> {
    let trimmed = line.trim_start();
    if trimmed.starts_with("WARNING:") {
        return Line::from(line.to_owned()).style(warning_style());
    }
    if let Some((number, rest)) = trimmed.split_once(". ")
        && !number.is_empty()
        && number.chars().all(|character| character.is_ascii_digit())
    {
        return Line::from(vec![
            Span::styled(format!("{number}. "), modal_label_style()),
            Span::styled(rest.to_owned(), active_style()),
        ]);
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Line::from(line.to_owned()).style(value_style().add_modifier(Modifier::UNDERLINED));
    }
    if trimmed.starts_with("git ") || trimmed.starts_with("gh ") {
        return Line::from(line.to_owned()).style(value_style());
    }
    if let Some((label, value)) = line.split_once(": ") {
        return Line::from(vec![
            Span::styled(format!("{label}: "), modal_label_style()),
            Span::styled(value.to_owned(), value_style()),
        ]);
    }
    if trimmed.ends_with(':') && !trimmed.contains(": ") {
        return Line::from(line.to_owned()).style(modal_label_style());
    }
    Line::from(line.to_owned()).style(body_style())
}

fn input_spans(value: &str, focused: bool) -> Vec<Span<'static>> {
    let mut spans = vec![
        Span::styled(
            "> ",
            if focused {
                modal_focus_style()
            } else {
                modal_label_style()
            },
        ),
        Span::styled(value.to_owned(), value_style()),
    ];
    if focused {
        spans.push(Span::styled("_", modal_focus_style()));
    }
    spans
}

fn new_key_modal_lines(mode: &Mode) -> Vec<Line<'static>> {
    let Mode::NewKey {
        name,
        name_suggestions,
        email,
        email_suggestions,
        email_custom,
        key_type,
        expiry_preset,
        expiry_custom,
        focus,
        error,
    } = mode
    else {
        return Vec::new();
    };
    let focus = *focus;
    let key_type = *key_type;
    let expiry_preset = *expiry_preset;
    let mut lines = vec![
        Line::from("Creates a key with gpg --generate-key.").style(body_style()),
        Line::default(),
    ];
    let field_line = |label: &str, field: NewKeyField, value: &str| {
        let mut spans = vec![Span::styled(
            format!("{label}: "),
            field_label_style(focus == field),
        )];
        spans.extend(input_spans(value, focus == field));
        Line::from(spans)
    };
    lines.push(field_line("Name", NewKeyField::Name, name));
    if focus == NewKeyField::Name {
        let options = name_options(name_suggestions);
        if options.len() > 1 {
            lines.push(Line::from("  Name choices (←/→):").style(modal_label_style()));
            let selected_index = name_option_index(name, &options);
            for (index, option) in options.iter().enumerate() {
                let selected = index == selected_index;
                let label = if option.is_empty() {
                    "Custom".to_owned()
                } else {
                    option.clone()
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        if selected { "  > " } else { "    " },
                        if selected {
                            modal_focus_style()
                        } else {
                            body_style()
                        },
                    ),
                    Span::styled(
                        label,
                        if selected {
                            active_style()
                        } else {
                            body_style()
                        },
                    ),
                ]));
            }
        }
    }
    lines.push(field_line("Email", NewKeyField::Email, email));
    if focus == NewKeyField::Email {
        let options = email_options(email_suggestions, email_custom);
        if options.len() > 1 {
            lines.push(Line::from("  Email choices (←/→):").style(modal_label_style()));
            for option in options {
                let selected = option == *email;
                let label = if option.is_empty() {
                    "(empty)".to_owned()
                } else {
                    option
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        if selected { "  > " } else { "    " },
                        if selected {
                            modal_focus_style()
                        } else {
                            body_style()
                        },
                    ),
                    Span::styled(
                        label,
                        if selected {
                            active_style()
                        } else {
                            body_style()
                        },
                    ),
                ]));
            }
        }
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        "Key type (←/→ or Space):",
        field_label_style(focus == NewKeyField::Algorithm),
    )));
    for choice in KeyType::ALL {
        let selected = choice == key_type;
        let mut spans = vec![
            Span::styled(
                if selected { "  > " } else { "    " },
                if selected {
                    modal_focus_style()
                } else {
                    body_style()
                },
            ),
            Span::styled(
                choice.label(),
                if selected {
                    active_style()
                } else {
                    body_style()
                },
            ),
        ];
        if choice == KeyType::default() {
            spans.push(Span::styled(
                format!("  {RECOMMENDED_ICON} recommended"),
                warning_style(),
            ));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(Span::styled(
        "Expiry (←/→ or Space):",
        field_label_style(focus == NewKeyField::Expiry),
    )));
    let mut expiry_spans = vec![Span::raw("  ")];
    for (index, preset) in ExpiryPreset::ALL.iter().enumerate() {
        if index > 0 {
            expiry_spans.push(Span::raw("   "));
        }
        if *preset == expiry_preset {
            expiry_spans.push(Span::styled("> ", modal_focus_style()));
            expiry_spans.push(Span::styled(preset.label(), active_style()));
        } else {
            expiry_spans.push(Span::raw("  "));
            expiry_spans.push(Span::styled(preset.label(), body_style()));
        }
    }
    lines.push(Line::from(expiry_spans));
    if expiry_preset == ExpiryPreset::Custom {
        let mut spans = vec![Span::styled(
            "Custom expiry: ",
            field_label_style(focus == NewKeyField::Expiry),
        )];
        spans.extend(input_spans(expiry_custom, focus == NewKeyField::Expiry));
        lines.push(Line::from(spans));
    }
    lines.push(Line::default());
    if let Some(message) = error.as_deref() {
        lines.push(Line::from(format!("Error: {message}")).style(error_style()));
    } else {
        lines.push(
            Line::from("Enter: next / create    Tab/↑↓: field    ←/→: choose    Esc: cancel")
                .style(modal_hint_style()),
        );
    }
    lines
}

struct App {
    gpg: Gpg,
    dir: PathBuf,
    rows: Vec<KeyRow>,
    table: TableState,
    mode: Mode,
    status: String,
    status_error: bool,
    running: bool,
}

#[derive(Clone)]
struct KeyRow {
    key: crate::gpg::SecretKey,
    record: bool,
    hello: HelloStatus,
}

#[derive(Clone, Debug)]
enum HelloStatus {
    Present,
    Absent,
    Error(String),
}

impl HelloStatus {
    fn label(&self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "missing",
            Self::Error(_) => "error",
        }
    }
}

enum Mode {
    Normal,
    Help,
    Message {
        title: String,
        text: String,
        retry: Option<Action>,
    },
    Confirm {
        action: Action,
        title: String,
        body: String,
    },
    InputConfirm {
        action: Action,
        title: String,
        body: String,
        expected: String,
        input: String,
        mismatch: bool,
    },
    NewKey {
        name: String,
        name_suggestions: Vec<String>,
        email: String,
        email_suggestions: Vec<String>,
        email_custom: String,
        key_type: KeyType,
        expiry_preset: ExpiryPreset,
        expiry_custom: String,
        focus: NewKeyField,
        error: Option<String>,
    },
    Publish(PublishState),
}

#[derive(Clone)]
enum Action {
    Associate {
        grip: String,
        fingerprint: String,
    },
    Forget {
        grip: String,
    },
    RemoveHello {
        grip: String,
    },
    DeleteGpgKey {
        primary_fingerprint: String,
        primary_key_id: String,
        grips: Vec<String>,
    },
    CreateKey {
        name: String,
        email: String,
        expiry: String,
        key_type: KeyType,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NoreplyKind {
    GitHub,
    GitLab,
    Other,
}

fn email_from_uid(uid: &str) -> Option<&str> {
    let (_, rest) = uid.rsplit_once('<')?;
    let (email, _) = rest.split_once('>')?;
    let email = email.trim();
    (!email.is_empty()).then_some(email)
}

fn noreply_kind(email: &str) -> Option<NoreplyKind> {
    let email = email.trim().to_ascii_lowercase();
    let (local, domain) = email.rsplit_once('@')?;
    if domain == "noreply.github.com" || domain.ends_with(".noreply.github.com") {
        Some(NoreplyKind::GitHub)
    } else if domain == "noreply.gitlab.com" || domain.ends_with(".noreply.gitlab.com") {
        Some(NoreplyKind::GitLab)
    } else {
        let local = local.replace(['-', '_'], "");
        let domain = domain.replace(['-', '_'], "");
        (local.contains("noreply") || domain.contains("noreply")).then_some(NoreplyKind::Other)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PublishService {
    GitHub,
    GitLab,
}

impl PublishService {
    const ALL: [Self; 2] = [Self::GitHub, Self::GitLab];

    fn name(self) -> &'static str {
        match self {
            Self::GitHub => "GitHub",
            Self::GitLab => "GitLab",
        }
    }

    fn url(self) -> &'static str {
        match self {
            Self::GitHub => "https://github.com/settings/gpg/new",
            Self::GitLab => "https://gitlab.com/-/user_settings/gpg_keys",
        }
    }

    fn email_url(self) -> &'static str {
        match self {
            Self::GitHub => "https://github.com/settings/emails",
            Self::GitLab => "https://gitlab.com/-/profile/emails",
        }
    }

    fn email_warning(self, key: &PublishKey) -> Option<String> {
        let email = email_from_uid(&key.uid)?;
        let kind = noreply_kind(email)?;
        if matches!(
            (self, kind),
            (Self::GitHub, NoreplyKind::GitHub) | (Self::GitLab, NoreplyKind::GitLab)
        ) {
            return None;
        }
        let source = match kind {
            NoreplyKind::GitHub => "GitHub no-reply",
            NoreplyKind::GitLab => "GitLab no-reply",
            NoreplyKind::Other => "no-reply",
        };
        Some(format!(
            "{email} is a {source} address, so {} cannot verify it. The key still works, but signed commits will not show Verified.",
            self.name()
        ))
    }

    fn warning_marker(self, key: &PublishKey) -> Option<&'static str> {
        self.email_warning(key).map(|_| match self {
            Self::GitHub => "!",
            Self::GitLab => "■",
        })
    }

    fn guide_lines(self, key: &PublishKey) -> Vec<String> {
        let mut lines = vec![
            format!("Selected key: {}", key.uid),
            format!("Fingerprint: {}", key.fingerprint),
        ];
        if let Some(warning) = self.email_warning(key) {
            lines.push(format!("WARNING: {warning}"));
        }
        lines.push(String::new());
        lines.extend([
            "1. Configure Git signing (use your shared or identity config if your gitconfig uses includes):".into(),
            format!("   git config --global user.signingkey {}", key.fingerprint),
            "   git config --global commit.gpgsign true".into(),
            "   git config --global tag.gpgsign true".into(),
            String::new(),
            "2. Copy the public key:".into(),
            "   Press c to copy the armored public key to the clipboard.".into(),
            String::new(),
        ]);
        match self {
            Self::GitHub => lines.extend([
                "3. Add the public key on GitHub:".into(),
                "   https://github.com/settings/gpg/new".into(),
                "   Settings -> SSH and GPG keys -> New GPG key".into(),
                "   Paste the copied key and select Add GPG key.".into(),
                "   Press g to upload it automatically with gh gpg-key add.".into(),
                "   If gh reports missing scopes, run:".into(),
                "   gh auth refresh -h github.com -s admin:gpg_key".into(),
                "   The key email must match a verified GitHub account email.".into(),
                String::new(),
                "4. Optional: verify the key email on GitHub:".into(),
                "   https://github.com/settings/emails".into(),
                "   Settings -> Emails; add the key email if missing, then verify it.".into(),
                "   A GitHub no-reply address is normally already verified.".into(),
                "   Press e to open email settings.".into(),
                String::new(),
                "5. Verify signed commits:".into(),
                "   Make a signed commit and push; GitHub should show Verified.".into(),
                "   Locally: git log --show-signature -1".into(),
            ]),
            Self::GitLab => lines.extend([
                "3. Add the public key on GitLab:".into(),
                "   https://gitlab.com/-/user_settings/gpg_keys".into(),
                "   Avatar -> Edit profile -> GPG keys -> Add new key".into(),
                "   Paste the copied key and select Add key.".into(),
                "   The key email must match a verified GitLab account email.".into(),
                String::new(),
                "4. Optional: verify the key email on GitLab:".into(),
                "   https://gitlab.com/-/profile/emails".into(),
                "   Avatar -> Edit profile -> Emails; add the key email, then verify it.".into(),
                "   Press e to open email settings.".into(),
                String::new(),
                "5. Verify signed commits:".into(),
                "   Make a signed commit and push; GitLab should show Verified.".into(),
                "   Locally: git log --show-signature -1".into(),
            ]),
        }
        lines
    }
}

struct PublishKey {
    fingerprint: String,
    key_id: String,
    uid: String,
}

struct PublishState {
    key: PublishKey,
    public_key: String,
    selected: usize,
    service: Option<PublishService>,
    scroll: u16,
    status: Option<(String, bool)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ExpiryPreset {
    Days30,
    Months3,
    Months6,
    #[default]
    Year1,
    Custom,
}

impl ExpiryPreset {
    const ALL: [Self; 5] = [
        Self::Days30,
        Self::Months3,
        Self::Months6,
        Self::Year1,
        Self::Custom,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Days30 => "30 days",
            Self::Months3 => "3 months",
            Self::Months6 => "6 months",
            Self::Year1 => "1 year",
            Self::Custom => "Custom",
        }
    }

    fn value(self) -> Option<&'static str> {
        match self {
            Self::Days30 => Some("30d"),
            Self::Months3 => Some("3m"),
            Self::Months6 => Some("6m"),
            Self::Year1 => Some("1y"),
            Self::Custom => None,
        }
    }

    fn next(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + 1) % Self::ALL.len()]
    }

    fn previous(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NewKeyField {
    Name,
    Email,
    Algorithm,
    Expiry,
}

impl NewKeyField {
    fn next(self) -> Self {
        match self {
            Self::Name => Self::Email,
            Self::Email => Self::Algorithm,
            Self::Algorithm => Self::Expiry,
            Self::Expiry => Self::Name,
        }
    }

    fn previous(self) -> Self {
        match self {
            Self::Name => Self::Expiry,
            Self::Email => Self::Name,
            Self::Algorithm => Self::Email,
            Self::Expiry => Self::Algorithm,
        }
    }
}

pub(crate) fn run(home: Option<&Path>) -> io::Result<()> {
    let home = home.ok_or_else(|| io::Error::other("Expected a local absolute GnuPG home"))?;
    let dir = session::cache_dir(Some(home))
        .ok_or_else(|| io::Error::other("Expected a local absolute GnuPG home"))?;
    let gpg = Gpg::new(home).map_err(io::Error::other)?;
    let mut app = App {
        gpg,
        dir,
        rows: Vec::new(),
        table: TableState::default(),
        mode: Mode::Normal,
        status: String::new(),
        status_error: false,
        running: true,
    };
    if let Err(error) = app.refresh() {
        app.mode = Mode::Message {
            title: "GnuPG error".into(),
            text: error,
            retry: None,
        };
    }
    let mut terminal = ratatui::try_init()?;
    let result = run_loop(&mut terminal, &mut app);
    let restored = ratatui::try_restore();
    result?;
    restored
}

fn run_loop(terminal: &mut DefaultTerminal, app: &mut App) -> io::Result<()> {
    while app.running {
        terminal.draw(|frame| app.draw(frame))?;
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                app.handle_key(terminal, key)?;
            }
            _ => {}
        }
    }
    Ok(())
}

impl App {
    fn refresh(&mut self) -> Result<(), String> {
        let selected_fingerprint = self
            .table
            .selected()
            .and_then(|index| self.rows.get(index))
            .map(|row| row.key.fingerprint.clone());
        let previous_index = self.table.selected();
        let keys = self.gpg.list_keys()?;
        let records = manage::entries(&self.dir)
            .map_err(|error| format!("Cannot read local records: {error}"))?;
        let rows = keys
            .into_iter()
            .map(|key| {
                let record = records.contains(&key.grip);
                let hello = match hello::has_key(&key.grip) {
                    Ok(true) => HelloStatus::Present,
                    Ok(false) => HelloStatus::Absent,
                    Err(error) => HelloStatus::Error(error),
                };
                KeyRow { key, record, hello }
            })
            .collect::<Vec<_>>();
        self.rows = rows;
        if self.rows.is_empty() {
            self.table.select(None);
        } else {
            let selected = selected_fingerprint
                .and_then(|fingerprint| {
                    self.rows
                        .iter()
                        .position(|row| row.key.fingerprint == fingerprint)
                })
                .or(previous_index)
                .unwrap_or(0)
                .min(self.rows.len() - 1);
            self.table.select(Some(selected));
        }
        Ok(())
    }

    fn selected_row(&self) -> Option<&KeyRow> {
        self.table.selected().and_then(|index| self.rows.get(index))
    }

    fn set_status(&mut self, text: impl Into<String>, error: bool) {
        self.status = text.into();
        self.status_error = error;
    }

    fn handle_key(&mut self, terminal: &mut DefaultTerminal, key: KeyEvent) -> io::Result<()> {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            self.running = false;
            return Ok(());
        }
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        match mode {
            Mode::Normal => self.handle_normal(terminal, key.code)?,
            Mode::Help => {
                if !matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?')
                ) {
                    self.mode = Mode::Help;
                }
            }
            Mode::Message { title, text, retry } => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ' | 'q') => {}
                KeyCode::Char('r' | 'R') if retry.is_some() => {
                    self.execute_action(terminal, retry.unwrap())?;
                }
                _ => self.mode = Mode::Message { title, text, retry },
            },
            Mode::Confirm {
                action,
                title,
                body,
            } => match key.code {
                KeyCode::Enter | KeyCode::Char('y' | 'Y') => {
                    self.execute_action(terminal, action)?;
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N') => {
                    self.set_status("Cancelled.", false);
                }
                _ => {
                    self.mode = Mode::Confirm {
                        action,
                        title,
                        body,
                    }
                }
            },
            Mode::InputConfirm {
                action,
                title,
                body,
                expected,
                input,
                mismatch,
            } => match key.code {
                KeyCode::Esc => {
                    self.set_status("Cancelled.", false);
                }
                KeyCode::Enter if input.eq_ignore_ascii_case(&expected) => {
                    self.execute_action(terminal, action)?;
                }
                KeyCode::Enter => {
                    self.mode = Mode::InputConfirm {
                        action,
                        title,
                        body,
                        expected,
                        input: String::new(),
                        mismatch: true,
                    };
                }
                KeyCode::Backspace => {
                    let mut input = input;
                    input.pop();
                    self.mode = Mode::InputConfirm {
                        action,
                        title,
                        body,
                        expected,
                        input,
                        mismatch: false,
                    };
                }
                KeyCode::Char(character) if character.is_ascii_hexdigit() => {
                    let mut input = input;
                    if input.len() < expected.len() {
                        input.push(character.to_ascii_uppercase());
                    }
                    self.mode = Mode::InputConfirm {
                        action,
                        title,
                        body,
                        expected,
                        input,
                        mismatch: false,
                    };
                }
                _ => {
                    self.mode = Mode::InputConfirm {
                        action,
                        title,
                        body,
                        expected,
                        input,
                        mismatch,
                    };
                }
            },
            Mode::NewKey {
                mut name,
                name_suggestions,
                mut email,
                email_suggestions,
                mut email_custom,
                mut key_type,
                mut expiry_preset,
                mut expiry_custom,
                mut focus,
                mut error,
            } => {
                let mut keep = true;
                match key.code {
                    KeyCode::Esc => {
                        keep = false;
                        self.set_status("Cancelled.", false);
                    }
                    KeyCode::Tab | KeyCode::Down => {
                        focus = focus.next();
                        error = None;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        focus = focus.previous();
                        error = None;
                    }
                    KeyCode::Left if focus == NewKeyField::Name => {
                        cycle_name_option(&mut name, &name_suggestions, false);
                        error = None;
                    }
                    KeyCode::Right if focus == NewKeyField::Name => {
                        cycle_name_option(&mut name, &name_suggestions, true);
                        error = None;
                    }
                    KeyCode::Left if focus == NewKeyField::Email => {
                        cycle_email_option(&mut email, &email_suggestions, &email_custom, false);
                        error = None;
                    }
                    KeyCode::Right if focus == NewKeyField::Email => {
                        cycle_email_option(&mut email, &email_suggestions, &email_custom, true);
                        error = None;
                    }
                    KeyCode::Left if focus == NewKeyField::Algorithm => {
                        key_type = key_type.previous();
                        error = None;
                    }
                    KeyCode::Right if focus == NewKeyField::Algorithm => {
                        key_type = key_type.next();
                        error = None;
                    }
                    KeyCode::Char(' ') if focus == NewKeyField::Algorithm => {
                        key_type = key_type.next();
                        error = None;
                    }
                    KeyCode::Left if focus == NewKeyField::Expiry => {
                        expiry_preset = expiry_preset.previous();
                        error = None;
                    }
                    KeyCode::Right if focus == NewKeyField::Expiry => {
                        expiry_preset = expiry_preset.next();
                        error = None;
                    }
                    KeyCode::Char(' ') if focus == NewKeyField::Expiry => {
                        expiry_preset = expiry_preset.next();
                        error = None;
                    }
                    KeyCode::Backspace => {
                        match focus {
                            NewKeyField::Name => {
                                name.pop();
                            }
                            NewKeyField::Email => {
                                email.pop();
                                if !email.is_empty() {
                                    email_custom = email.clone();
                                }
                            }
                            NewKeyField::Expiry => {
                                if expiry_preset == ExpiryPreset::Custom {
                                    expiry_custom.pop();
                                }
                            }
                            NewKeyField::Algorithm => {}
                        }
                        error = None;
                    }
                    KeyCode::Char(character) if !character.is_control() => {
                        match focus {
                            NewKeyField::Name if name.chars().count() < 200 => {
                                name.push(character);
                            }
                            NewKeyField::Email if email.chars().count() < 254 => {
                                email.push(character);
                                email_custom = email.clone();
                            }
                            NewKeyField::Expiry
                                if expiry_preset == ExpiryPreset::Custom
                                    && expiry_custom.chars().count() < 24 =>
                            {
                                expiry_custom.push(character);
                            }
                            _ => {}
                        }
                        error = None;
                    }
                    KeyCode::Enter => match focus {
                        NewKeyField::Name => match validate_name(&name) {
                            Err(message) => error = Some(message),
                            Ok(_) => {
                                focus = NewKeyField::Email;
                                error = None;
                            }
                        },
                        NewKeyField::Email => match validate_email(&email) {
                            Err(message) => error = Some(message),
                            Ok(_) => {
                                focus = NewKeyField::Algorithm;
                                error = None;
                            }
                        },
                        NewKeyField::Algorithm => {
                            focus = NewKeyField::Expiry;
                            error = None;
                        }
                        NewKeyField::Expiry => {
                            let expiry_value = match expiry_preset {
                                ExpiryPreset::Custom => expiry_custom.trim(),
                                preset => preset.value().unwrap_or_default(),
                            };
                            let validation = validate_name(&name)
                                .and_then(|_| validate_email(&email))
                                .and_then(|_| validate_expiry(expiry_value));
                            match validation {
                                Err(message) => {
                                    focus = if validate_name(&name).is_err() {
                                        NewKeyField::Name
                                    } else if validate_email(&email).is_err() {
                                        NewKeyField::Email
                                    } else {
                                        NewKeyField::Expiry
                                    };
                                    error = Some(message);
                                }
                                Ok(expiry) => {
                                    keep = false;
                                    self.execute_action(
                                        terminal,
                                        Action::CreateKey {
                                            name: name.trim().to_owned(),
                                            email: email.trim().to_owned(),
                                            expiry: expiry.to_owned(),
                                            key_type,
                                        },
                                    )?;
                                }
                            }
                        }
                    },
                    _ => {}
                }
                if keep {
                    self.mode = Mode::NewKey {
                        name,
                        name_suggestions,
                        email,
                        email_suggestions,
                        email_custom,
                        key_type,
                        expiry_preset,
                        expiry_custom,
                        focus,
                        error,
                    };
                }
            }
            Mode::Publish(state) => self.handle_publish(state, key.code),
        }
        Ok(())
    }

    fn handle_normal(&mut self, terminal: &mut DefaultTerminal, code: KeyCode) -> io::Result<()> {
        match code {
            KeyCode::Char('q') => self.running = false,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::PageUp => self.move_selection(-8),
            KeyCode::PageDown => self.move_selection(8),
            KeyCode::Home | KeyCode::Char('g') => {
                if !self.rows.is_empty() {
                    self.table.select(Some(0));
                }
            }
            KeyCode::End | KeyCode::Char('G') => {
                if !self.rows.is_empty() {
                    self.table.select(Some(self.rows.len() - 1));
                }
            }
            KeyCode::Char('r') => match self.refresh() {
                Ok(()) => self.set_status(format!("Loaded {} key(s).", self.rows.len()), false),
                Err(error) => {
                    self.mode = Mode::Message {
                        title: "Refresh failed".into(),
                        text: error,
                        retry: None,
                    };
                }
            },
            KeyCode::Char('a') | KeyCode::Enter => self.begin_association(terminal)?,
            KeyCode::Char('f') => self.begin_forget(),
            KeyCode::Char('x') => self.begin_remove_hello(),
            KeyCode::Char('n') => {
                self.mode = Mode::NewKey {
                    name: String::new(),
                    name_suggestions: git_config_names(),
                    email: String::new(),
                    email_suggestions: git_config_emails(),
                    email_custom: String::new(),
                    key_type: KeyType::default(),
                    expiry_preset: ExpiryPreset::default(),
                    expiry_custom: String::new(),
                    focus: NewKeyField::Name,
                    error: None,
                };
            }
            KeyCode::Char('d') => self.begin_delete_gpg(),
            KeyCode::Char('p') => self.begin_publish(),
            _ => {}
        }
        Ok(())
    }

    fn move_selection(&mut self, delta: isize) {
        if self.rows.is_empty() {
            self.table.select(None);
            return;
        }
        let current = self.table.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, self.rows.len() as isize - 1) as usize;
        self.table.select(Some(next));
    }

    fn begin_association(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        let Some(row) = self.selected_row().cloned() else {
            self.set_status("No key selected.", true);
            return Ok(());
        };
        if !row.key.can_sign() {
            self.set_status(
                "The selected key cannot sign. Select a signing key or subkey.",
                true,
            );
            return Ok(());
        }
        if row.record {
            self.set_status(
                "A saved passphrase already exists for this keygrip. Press f to forget it first.",
                true,
            );
            return Ok(());
        }
        self.execute_action(
            terminal,
            Action::Associate {
                grip: row.key.grip,
                fingerprint: row.key.fingerprint,
            },
        )
    }

    fn begin_forget(&mut self) {
        let Some(row) = self.selected_row().cloned() else {
            self.set_status("No key selected.", true);
            return;
        };
        if !row.record {
            self.set_status("No saved passphrase exists for this keygrip.", false);
            return;
        }
        let body = format!(
            "Forget the saved passphrase for this key?\n\nUID: {}\nKeygrip: {}\n\nThe Windows Hello key stays on this device and is reused when you associate again. Make sure you know the original GPG passphrase.\n\nEnter or y confirms; Esc or n cancels.",
            row.key.uid, row.key.grip
        );
        self.mode = Mode::Confirm {
            action: Action::Forget { grip: row.key.grip },
            title: "Forget saved passphrase".into(),
            body,
        };
    }

    fn begin_remove_hello(&mut self) {
        let Some(row) = self.selected_row().cloned() else {
            self.set_status("No key selected.", true);
            return;
        };
        if !row.record && matches!(row.hello, HelloStatus::Absent) {
            self.set_status(
                "No saved passphrase record or Windows Hello key was found for this keygrip.",
                false,
            );
            return;
        }
        let body = if row.record {
            format!(
                "Delete the saved passphrase record and its Windows Hello key for this key?\n\nUID: {}\nKeygrip: {}\n\nYou will need the original GPG passphrase to associate this key again.\n\nEnter or y confirms; Esc or n cancels.",
                row.key.uid, row.key.grip
            )
        } else {
            format!(
                "Delete the unused Windows Hello key for this keygrip?\n\nUID: {}\nKeygrip: {}\n\nNo saved passphrase record exists for this keygrip.\n\nEnter or y confirms; Esc or n cancels.",
                row.key.uid, row.key.grip
            )
        };
        self.mode = Mode::Confirm {
            action: Action::RemoveHello { grip: row.key.grip },
            title: "Remove Windows Hello association".into(),
            body,
        };
    }

    fn begin_delete_gpg(&mut self) {
        let Some(row) = self.selected_row().cloned() else {
            self.set_status("No key selected.", true);
            return;
        };
        if !row.key.primary {
            self.set_status(
                "Select the primary key row to delete the GPG key and its subkeys.",
                true,
            );
            return;
        }
        let primary_id = row.key.primary_fingerprint
            [row.key.primary_fingerprint.len().saturating_sub(16)..]
            .to_owned();
        let mut grips = self
            .rows
            .iter()
            .filter(|candidate| candidate.key.primary_fingerprint == row.key.primary_fingerprint)
            .map(|candidate| candidate.key.grip.clone())
            .collect::<Vec<_>>();
        grips.sort();
        grips.dedup();
        let body = format!(
            "Permanently delete this GPG primary key and all of its subkeys?\n\nUID: {}\nPrimary fingerprint: {}\n\nIts saved passphrase records and Windows Hello keys will also be removed. This cannot be undone.\n\nType the primary key ID to confirm.",
            row.key.uid, row.key.primary_fingerprint
        );
        self.mode = Mode::InputConfirm {
            action: Action::DeleteGpgKey {
                primary_fingerprint: row.key.primary_fingerprint,
                primary_key_id: primary_id.clone(),
                grips,
            },
            title: "Delete GPG key".into(),
            body,
            expected: primary_id,
            input: String::new(),
            mismatch: false,
        };
    }

    fn begin_publish(&mut self) {
        let Some(row) = self.selected_row().cloned() else {
            self.set_status("No key selected.", true);
            return;
        };
        let primary_fingerprint = row.key.primary_fingerprint.clone();
        let key_id = primary_fingerprint[primary_fingerprint.len().saturating_sub(16)..].to_owned();
        match self.gpg.export_public_key(&primary_fingerprint) {
            Ok(public_key) => {
                self.mode = Mode::Publish(PublishState {
                    key: PublishKey {
                        fingerprint: primary_fingerprint,
                        key_id,
                        uid: row.key.uid,
                    },
                    public_key,
                    selected: 0,
                    service: None,
                    scroll: 0,
                    status: None,
                });
            }
            Err(error) => {
                self.mode = Mode::Message {
                    title: "Public key export failed".into(),
                    text: error,
                    retry: None,
                };
            }
        }
    }

    fn handle_publish(&mut self, mut state: PublishState, code: KeyCode) {
        let Some(service) = state.service else {
            match code {
                KeyCode::Esc | KeyCode::Char('q') => {}
                KeyCode::Up | KeyCode::Char('k') => {
                    state.selected = state.selected.saturating_sub(1);
                    self.mode = Mode::Publish(state);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    state.selected = (state.selected + 1).min(PublishService::ALL.len() - 1);
                    self.mode = Mode::Publish(state);
                }
                KeyCode::Enter => {
                    state.service = Some(PublishService::ALL[state.selected]);
                    state.scroll = 0;
                    state.status = None;
                    self.mode = Mode::Publish(state);
                }
                _ => self.mode = Mode::Publish(state),
            }
            return;
        };

        match code {
            KeyCode::Esc | KeyCode::Left | KeyCode::Char('h') => {
                state.service = None;
                state.scroll = 0;
                state.status = None;
                self.mode = Mode::Publish(state);
            }
            KeyCode::Char('q') => {}
            KeyCode::Up | KeyCode::Char('k') => {
                state.scroll = state.scroll.saturating_sub(1);
                self.mode = Mode::Publish(state);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                state.scroll = state.scroll.saturating_add(1);
                self.mode = Mode::Publish(state);
            }
            KeyCode::PageUp => {
                state.scroll = state.scroll.saturating_sub(5);
                self.mode = Mode::Publish(state);
            }
            KeyCode::PageDown => {
                state.scroll = state.scroll.saturating_add(5);
                self.mode = Mode::Publish(state);
            }
            KeyCode::Home => {
                state.scroll = 0;
                self.mode = Mode::Publish(state);
            }
            KeyCode::Char('c') => {
                state.status = Some(match copy_to_clipboard(&state.public_key) {
                    Ok(()) => ("Public key copied to clipboard.".into(), false),
                    Err(error) => (format!("Copy failed: {error}"), true),
                });
                self.mode = Mode::Publish(state);
            }
            KeyCode::Char('o') => {
                state.status = Some(match open_url(service.url()) {
                    Ok(()) => (format!("Opened {}.", service.url()), false),
                    Err(error) => (format!("Open failed: {error}"), true),
                });
                self.mode = Mode::Publish(state);
            }
            KeyCode::Char('e') => {
                state.status = Some(match open_url(service.email_url()) {
                    Ok(()) => (format!("Opened {}.", service.email_url()), false),
                    Err(error) => (format!("Open failed: {error}"), true),
                });
                self.mode = Mode::Publish(state);
            }
            KeyCode::Char('g') if service == PublishService::GitHub => {
                match upload_github_gpg_key(&state.key, &state.public_key) {
                    Ok(message) => {
                        self.mode = Mode::Message {
                            title: "GitHub GPG key uploaded".into(),
                            text: format!(
                                "{message}\n\nManage keys: https://github.com/settings/gpg_keys"
                            ),
                            retry: None,
                        };
                    }
                    Err(error) => {
                        self.mode = Mode::Message {
                            title: "GitHub upload failed".into(),
                            text: format!(
                                "{error}\n\nUpload manually at https://github.com/settings/gpg/new. Reopen the publish guide (p) and press c to copy the public key."
                            ),
                            retry: None,
                        };
                    }
                }
            }
            _ => self.mode = Mode::Publish(state),
        }
    }

    fn execute_action(&mut self, terminal: &mut DefaultTerminal, action: Action) -> io::Result<()> {
        let retry = matches!(&action, Action::Associate { .. } | Action::CreateKey { .. })
            .then(|| action.clone());
        let result: Result<String, String> = match action {
            Action::Associate { grip, fingerprint } => {
                let preserve_hello = !matches!(hello::has_key(&grip), Ok(false));
                suspend(terminal, || {
                    associate_action(&self.gpg, &self.dir, &grip, &fingerprint, preserve_hello)
                })?
            }
            Action::Forget { grip } => forget_action(&self.dir, &grip),
            Action::RemoveHello { grip } => remove_hello_action(&self.dir, &grip),
            Action::DeleteGpgKey {
                primary_fingerprint,
                primary_key_id,
                grips,
            } => delete_gpg_action(
                &self.gpg,
                &self.dir,
                &primary_fingerprint,
                &primary_key_id,
                &grips,
            ),
            Action::CreateKey {
                name,
                email,
                expiry,
                key_type,
            } => match manage::entries(&self.dir) {
                Err(error) => Err(format!(
                    "Cannot inspect local records before creating the key: {error}"
                )),
                Ok(before) => {
                    let outcome = suspend(terminal, || {
                        self.gpg.create_key(&name, &email, &expiry, key_type)
                    })?;
                    match outcome {
                        Ok(()) => match manage::entries(&self.dir) {
                            Ok(entries) => {
                                let added = entries.difference(&before).count();
                                if added > 0 {
                                    Ok(format!(
                                        "GPG key created. {added} passphrase record(s) saved with Windows Hello."
                                    ))
                                } else {
                                    Ok("GPG key created. No Windows Hello record saved yet; select the key and press a/Enter to associate it.".into())
                                }
                            }
                            Err(error) => Ok(format!(
                                "GPG key created, but local records could not be checked: {error}"
                            )),
                        },
                        Err(error) => match rollback_new_records(&self.dir, &before) {
                            Ok(0) => Err(error),
                            Ok(removed) => Err(format!(
                                "{error}\nRemoved {removed} newly saved passphrase record(s)."
                            )),
                            Err(cleanup) => Err(format!("{error}\n{cleanup}")),
                        },
                    }
                }
            },
        };
        self.finish_action(result, retry);
        Ok(())
    }

    fn finish_action(&mut self, result: Result<String, String>, retry: Option<Action>) {
        let refresh_error = self.refresh().err();
        match result {
            Ok(message) => {
                if let Some(error) = refresh_error {
                    self.set_status(format!("{message} Refresh failed: {error}"), true);
                } else {
                    self.set_status(message, false);
                }
            }
            Err(message) => {
                let text = match refresh_error {
                    Some(error) => format!("{message}\n\nRefresh failed: {error}"),
                    None => message,
                };
                let status = if retry.is_some() {
                    "Action failed. Press r to retry or close the message."
                } else {
                    "Action failed. Close the message to continue."
                };
                self.set_status(status, true);
                self.mode = Mode::Message {
                    title: "Action failed".into(),
                    text,
                    retry,
                };
            }
        }
    }

    fn draw(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        if let Mode::Publish(state) = &self.mode {
            draw_publish(frame, state);
            return;
        }
        let footer = footer_line_for(
            &self.footer_hints(),
            (!self.status.is_empty()).then_some((self.status.as_str(), self.status_error)),
            area.width,
        );
        let detail_height = if self.selected_row().is_some_and(|row| !row.key.primary) {
            9
        } else {
            8
        };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(5),
                Constraint::Length(detail_height),
                Constraint::Length(1),
            ])
            .split(area);
        let header = Line::from(vec![
            Span::styled(" pfw tui", active_style()),
            Span::raw("  ·  GnuPG keys and Windows Hello  ·  "),
            Span::styled(format!("{} key(s)", self.rows.len()), option_key_style()),
        ]);
        frame.render_widget(Paragraph::new(header), chunks[0]);

        let rows = self
            .rows
            .iter()
            .map(|row| {
                let saved = if row.record {
                    Cell::from("saved").style(Style::default().fg(Color::Green))
                } else {
                    Cell::from("-").style(inactive_style())
                };
                let hello = match &row.hello {
                    HelloStatus::Present => {
                        Cell::from(row.hello.label()).style(Style::default().fg(Color::Green))
                    }
                    HelloStatus::Absent => Cell::from(row.hello.label()).style(inactive_style()),
                    HelloStatus::Error(_) => {
                        Cell::from(row.hello.label()).style(Style::default().fg(Color::Red))
                    }
                };
                Row::new(vec![
                    Cell::from(row.key.key_id.clone()).style(Style::default().fg(Color::Cyan)),
                    Cell::from(row.key.usage()),
                    Cell::from(row.key.uid.clone()),
                    saved,
                    hello,
                ])
            })
            .collect::<Vec<_>>();
        let table = Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Length(22),
                Constraint::Min(20),
                Constraint::Length(7),
                Constraint::Length(8),
            ],
        )
        .header(
            Row::new(vec![
                Cell::from("Key ID"),
                Cell::from("Type / use"),
                Cell::from("User ID"),
                Cell::from("Saved"),
                Cell::from("Hello"),
            ])
            .style(option_key_style()),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(active_style())
                .title(Line::from(" GPG secret keys ").style(active_style())),
        )
        .column_spacing(1)
        .highlight_symbol("> ")
        .row_highlight_style(selected_style());
        frame.render_stateful_widget(table, chunks[1], &mut self.table);

        let details = self.detail_lines();
        frame.render_widget(
            Paragraph::new(details).wrap(Wrap { trim: false }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(inactive_style())
                    .title(
                        Line::from(" Selected key ").style(
                            Style::default()
                                .fg(Color::Gray)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ),
            ),
            chunks[2],
        );

        frame.render_widget(Paragraph::new(footer), chunks[3]);

        self.draw_modal(frame);
    }

    fn footer_hints(&self) -> Vec<(&'static str, &'static str)> {
        let mut hints = Vec::new();
        if let Some(row) = self.selected_row() {
            if row.key.can_sign() && !row.record {
                hints.push(("a/Enter", "associate"));
            }
            if row.record {
                hints.push(("f", "forget saved"));
                if matches!(row.hello, HelloStatus::Present) {
                    hints.push(("x", "remove record + Hello"));
                } else {
                    hints.push(("x", "remove saved record"));
                }
            } else if !matches!(row.hello, HelloStatus::Absent) {
                hints.push(("x", "remove Hello key"));
            }
            hints.push(("p", "publish key"));
            if row.key.primary {
                hints.push(("d", "delete GPG key"));
            }
        }
        hints.push(("n", "new key"));
        hints.push(("r", "refresh"));
        if self.rows.len() > 1 {
            hints.push(("↑↓", "select"));
        }
        hints.push(("?", "help"));
        hints.push(("q", "quit"));
        hints
    }

    fn detail_lines(&self) -> Vec<Line<'static>> {
        let Some(row) = self.selected_row() else {
            return vec![Line::from(
                "No secret keys found. Press n to create one, or r to refresh.",
            )];
        };
        let hello = match &row.hello {
            HelloStatus::Present => "present".to_owned(),
            HelloStatus::Absent => "missing".to_owned(),
            HelloStatus::Error(error) => format!("error: {error}"),
        };
        let algorithm = if row.key.algorithm.is_empty() {
            "unknown"
        } else {
            row.key.algorithm.as_str()
        };
        let hint = if !row.key.can_sign() {
            if row.record {
                "This key cannot sign. Press f to forget the saved passphrase or x to remove the record."
            } else if !matches!(row.hello, HelloStatus::Absent) {
                "This key cannot sign. Press x to remove its unused Windows Hello key."
            } else {
                "This key cannot sign. Select a signing key or subkey to associate."
            }
        } else if row.record {
            "Already associated. Press f to forget the saved passphrase or x to remove the record and Hello key."
        } else {
            "Press a or Enter to associate: enter GPG passphrase, select Remember, approve Windows Hello."
        };
        let mut lines = vec![Line::from(vec![
            Span::styled("UID   ", detail_label_style()),
            Span::raw(row.key.uid.clone()),
        ])];
        if !row.key.primary {
            let parent_id = &row.key.primary_fingerprint
                [row.key.primary_fingerprint.len().saturating_sub(16)..];
            lines.push(Line::from(vec![
                Span::styled("Parent", detail_label_style()),
                Span::raw(format!("{parent_id} · {}", row.key.primary_fingerprint)),
            ]));
        }
        lines.extend([
            Line::from(vec![
                Span::styled("Key   ", detail_label_style()),
                Span::raw(format!(
                    "{} · {} · {algorithm}",
                    row.key.key_id,
                    row.key.usage()
                )),
            ]),
            Line::from(vec![
                Span::styled("FPR   ", detail_label_style()),
                Span::raw(row.key.fingerprint.clone()),
            ]),
            Line::from(vec![
                Span::styled("GRIP  ", detail_label_style()),
                Span::raw(row.key.grip.clone()),
            ]),
            Line::from(vec![
                Span::styled("State ", detail_label_style()),
                Span::raw(format!(
                    "record {} · Windows Hello key {hello}",
                    if row.record { "saved" } else { "missing" }
                )),
            ]),
            Line::from(hint),
        ]);
        lines
    }

    fn draw_modal(&self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let (width_percent, height_percent, title, lines) = match &self.mode {
            Mode::Normal | Mode::Publish(_) => return,
            Mode::Help => {
                let body = HELP.to_owned();
                let lines = style_modal_body(&body, &self.mode);
                (94, 84, " Help ".to_owned(), lines)
            }
            Mode::Message { title, text, retry } => {
                let body = format!(
                    "{text}\n\n{}",
                    if retry.is_some() {
                        "r: retry    Enter / Esc: close"
                    } else {
                        "Enter / Esc: close"
                    }
                );
                let lines = style_modal_body(&body, &self.mode);
                (84, 66, format!(" {title} "), lines)
            }
            Mode::Confirm { title, body, .. } => {
                let lines = style_modal_body(body, &self.mode);
                (82, 52, format!(" {title} "), lines)
            }
            Mode::InputConfirm {
                title,
                body,
                expected,
                input,
                mismatch,
                ..
            } => {
                let text = format!(
                    "{body}\n\nExpected key ID: {expected}\n\n> {input}{}\n\nBackspace: edit    Enter: confirm    Esc: cancel",
                    if *mismatch {
                        "\n\nKey ID does not match. Input cleared."
                    } else {
                        ""
                    }
                );
                let lines = style_modal_body(&text, &self.mode);
                (86, 66, format!(" {title} "), lines)
            }
            Mode::NewKey { .. } => {
                let lines = new_key_modal_lines(&self.mode);
                (94, 96, " New GPG key ".to_owned(), lines)
            }
        };
        let width = area.width.saturating_mul(width_percent) / 100;
        let height = area.height.saturating_mul(height_percent) / 100;
        let rect = Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        );
        frame.render_widget(Clear, rect);
        let accent = match &self.mode {
            Mode::Message { title, .. } if !title.contains("uploaded") => error_style(),
            Mode::Confirm { .. } => warning_style(),
            Mode::InputConfirm { .. } => error_style(),
            _ => active_style(),
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(accent)
            .title(Line::from(title).style(accent));
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(block),
            rect,
        );
    }
}

fn footer_line_for(
    hints: &[(&'static str, &'static str)],
    status: Option<(&str, bool)>,
    width: u16,
) -> Line<'static> {
    let width = width as usize;
    let version = format!("v{}", crate::VERSION);
    let version_width = version.chars().count();
    if width <= version_width {
        return Line::from(Span::styled(
            version.chars().take(width).collect::<String>(),
            inactive_style(),
        ));
    }

    let max_left = width.saturating_sub(version_width + 2);
    let mut spans = Vec::new();
    let mut used = 0usize;

    if let Some((text, error)) = status
        && !text.is_empty()
        && max_left > 0
    {
        let (text, text_width) = fit_footer_text(text, max_left);
        let style = if error {
            Style::default().fg(Color::Red)
        } else {
            Style::default().fg(Color::Green)
        };
        if text_width > 0 {
            spans.push(Span::styled(text, style));
            used = text_width;
        }
    }

    for (key, label) in hints.iter().copied() {
        let item_width = key.chars().count() + 1 + label.chars().count();
        let separator = if spans.is_empty() { 0 } else { 2 };
        if used + separator + item_width > max_left {
            break;
        }
        if separator > 0 {
            spans.push(Span::raw("  "));
            used += separator;
        }
        spans.push(Span::styled(key, option_key_style()));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(label, option_style()));
        used += item_width;
    }

    let padding = width.saturating_sub(used + version_width);
    if padding > 0 {
        spans.push(Span::raw(" ".repeat(padding)));
    }
    spans.push(Span::styled(version, inactive_style()));
    Line::from(spans)
}

fn fit_footer_text(text: &str, max_width: usize) -> (String, usize) {
    let count = text.chars().count();
    if count <= max_width {
        return (text.to_owned(), count);
    }
    if max_width == 0 {
        return (String::new(), 0);
    }
    let mut out = text
        .chars()
        .take(max_width.saturating_sub(1))
        .collect::<String>();
    out.push('…');
    let width = out.chars().count();
    (out, width)
}

fn draw_publish(frame: &mut Frame<'_>, state: &PublishState) {
    let area = frame.area();
    let hints: Vec<(&'static str, &'static str)> = match state.service {
        None => vec![("↑↓", "select"), ("Enter", "open"), ("Esc/q", "close")],
        Some(service) => {
            let mut hints: Vec<(&'static str, &'static str)> = vec![
                ("↑↓", "scroll"),
                ("c", "copy public key"),
                ("o", "open settings"),
                ("e", "email settings"),
            ];
            if service == PublishService::GitHub {
                hints.push(("g", "gh upload"));
            }
            hints.push(("Esc", "back"));
            hints.push(("q", "close"));
            hints
        }
    };
    let footer = footer_line_for(
        &hints,
        state
            .status
            .as_ref()
            .map(|(message, error)| (message.as_str(), *error)),
        area.width,
    );
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);
    let section = match state.service {
        None => "choose service".to_owned(),
        Some(service) => match service.warning_marker(&state.key) {
            Some(marker) => format!("{} {marker}", service.name()),
            None => service.name().to_owned(),
        },
    };
    let header = Line::from(vec![
        Span::styled(" pfw tui", active_style()),
        Span::raw("  ·  Publish GPG key  ·  "),
        Span::styled(section, modal_label_style()),
        Span::raw(format!("  ·  {}", state.key.key_id)),
    ]);
    frame.render_widget(Paragraph::new(header), chunks[0]);

    if let Some(service) = state.service {
        let lines = service
            .guide_lines(&state.key)
            .into_iter()
            .map(|line| style_publish_guide_line(&line))
            .collect::<Vec<_>>();
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((state.scroll, 0))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(active_style())
                        .title(Line::from(format!(" {} ", service.name())).style(active_style())),
                ),
            chunks[1],
        );
    } else {
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Key   ", modal_label_style()),
                Span::styled(
                    format!("{} · {}", state.key.key_id, state.key.uid),
                    value_style(),
                ),
            ]),
            Line::from(vec![
                Span::styled("FPR   ", modal_label_style()),
                Span::styled(state.key.fingerprint.clone(), value_style()),
            ]),
            Line::from(""),
            Line::from(
                "Select a service for Git signing config commands, a copyable public key, and upload steps.",
            )
            .style(body_style()),
            Line::from("This works for existing and newly created GPG keys.").style(body_style()),
            Line::from(""),
        ];
        for (index, service) in PublishService::ALL.iter().enumerate() {
            let selected = index == state.selected;
            let marker = if selected { "> " } else { "  " };
            let base_style = if selected {
                selected_style()
            } else {
                active_style()
            };
            let mut spans = vec![Span::styled(
                format!("{marker}{}", service.name()),
                base_style,
            )];
            if let Some(symbol) = service.warning_marker(&state.key) {
                let style = if selected {
                    selected_style()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                };
                spans.push(Span::styled(format!(" {symbol}"), style));
            }
            lines.push(Line::from(spans));
            if let Some(warning) = service.email_warning(&state.key) {
                lines.push(Line::from(format!("    WARNING: {warning}")).style(warning_style()));
            }
            lines.push(
                Line::from(match service {
                    PublishService::GitHub => {
                        "    GitHub: copy the public key or upload with gh gpg-key add"
                    }
                    PublishService::GitLab => {
                        "    GitLab: copy the public key and paste it into GPG keys"
                    }
                })
                .style(inactive_style()),
            );
        }
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(active_style())
                    .title(Line::from(" Publish target ").style(active_style())),
            ),
            chunks[1],
        );
    }
    frame.render_widget(Paragraph::new(footer), chunks[2]);
}

fn copy_to_clipboard(text: &str) -> Result<(), String> {
    let mut child = Command::new("clip.exe")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Cannot run clip.exe: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|error| format!("Cannot write to clipboard: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("Cannot wait for clip.exe: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(if stderr.trim().is_empty() {
            format!("clip.exe failed ({})", output.status)
        } else {
            format!("clip.exe failed: {}", stderr.trim())
        })
    }
}

fn open_url(url: &str) -> Result<(), String> {
    let output = Command::new("cmd.exe")
        .args(["/C", "start", "", url])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("Cannot open browser: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(if stderr.trim().is_empty() {
            format!("cmd.exe failed ({})", output.status)
        } else {
            format!("cmd.exe failed: {}", stderr.trim())
        })
    }
}

fn upload_github_gpg_key(key: &PublishKey, public_key: &str) -> Result<String, String> {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("pfw-gpg-{}-{unique}.asc", std::process::id()));
    std::fs::write(&path, public_key)
        .map_err(|error| format!("Cannot write temporary public key: {error}"))?;
    let title = format!("pfw {}", key.key_id);
    let output = Command::new("gh")
        .args(["gpg-key", "add", "--title", &title])
        .arg(&path)
        .output();
    let _ = std::fs::remove_file(&path);
    let output = output.map_err(|error| format!("Cannot run gh: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        if !stdout.trim().is_empty() {
            Ok(stdout.trim().to_owned())
        } else if !stderr.trim().is_empty() {
            Ok(stderr.trim().to_owned())
        } else {
            Ok("GitHub accepted the GPG key.".into())
        }
    } else if !stderr.trim().is_empty() {
        Err(format!("gh gpg-key add failed: {}", stderr.trim()))
    } else if !stdout.trim().is_empty() {
        Err(format!("gh gpg-key add failed: {}", stdout.trim()))
    } else {
        Err(format!("gh gpg-key add failed ({})", output.status))
    }
}

fn git_config_names() -> Vec<String> {
    let Ok(output) = Command::new("git")
        .args(["config", "--null", "--get-all", "user.name"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_configured_names(&String::from_utf8_lossy(&output.stdout))
}

fn parse_configured_names(output: &str) -> Vec<String> {
    let mut names = Vec::new();
    for raw in output.split('\0') {
        let name = raw.trim();
        if !name.is_empty() && validate_name(name).is_ok() && !names.iter().any(|seen| seen == name)
        {
            names.push(name.to_owned());
        }
    }
    names
}

fn name_options(suggestions: &[String]) -> Vec<String> {
    let mut options = suggestions.to_vec();
    options.push(String::new());
    options
}

fn name_option_index(name: &str, options: &[String]) -> usize {
    let name = name.trim();
    if !name.is_empty()
        && let Some(index) = options.iter().position(|option| option == name)
    {
        return index;
    }
    options.len().saturating_sub(1)
}

fn cycle_name_option(name: &mut String, suggestions: &[String], forward: bool) {
    let options = name_options(suggestions);
    let index = name_option_index(name, &options);
    let next = if forward {
        (index + 1) % options.len()
    } else {
        (index + options.len() - 1) % options.len()
    };
    *name = options[next].clone();
}

fn git_config_emails() -> Vec<String> {
    let Ok(output) = Command::new("git")
        .args(["config", "--null", "--get-all", "user.email"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_configured_emails(&String::from_utf8_lossy(&output.stdout))
}

fn parse_configured_emails(output: &str) -> Vec<String> {
    let mut emails = Vec::new();
    for raw in output.split('\0') {
        let email = raw.trim();
        if !email.is_empty()
            && validate_email(email).is_ok()
            && !emails.iter().any(|seen| seen == email)
        {
            emails.push(email.to_owned());
        }
    }
    emails
}

fn email_options(suggestions: &[String], custom: &str) -> Vec<String> {
    let mut options = suggestions.to_vec();
    let custom = custom.trim();
    if !custom.is_empty() && !options.iter().any(|option| option == custom) {
        options.push(custom.to_owned());
    }
    options.push(String::new());
    options
}

fn cycle_email_option(email: &mut String, suggestions: &[String], custom: &str, forward: bool) {
    let options = email_options(suggestions, custom);
    let next = match options.iter().position(|option| option == email) {
        Some(index) if forward => (index + 1) % options.len(),
        Some(index) => (index + options.len() - 1) % options.len(),
        None if forward => 0,
        None => options.len() - 1,
    };
    *email = options[next].clone();
}

fn suspend<T>(terminal: &mut DefaultTerminal, action: impl FnOnce() -> T) -> io::Result<T> {
    ratatui::try_restore()?;
    execute!(io::stdout(), Show)?;
    let result = action();
    *terminal = ratatui::try_init()?;
    terminal.clear()?;
    Ok(result)
}

fn associate_action(
    gpg: &Gpg,
    dir: &Path,
    grip: &str,
    fingerprint: &str,
    preserve_hello: bool,
) -> Result<String, String> {
    let signed = gpg.sign_test(fingerprint);
    let records =
        manage::entries(dir).map_err(|error| format!("Cannot inspect local records: {error}"));
    match (signed, records) {
        (Ok(()), Ok(records)) => {
            if records.contains(grip) {
                Ok(
                    "Windows Hello association saved. GPG signed with the entered passphrase."
                        .into(),
                )
            } else {
                Err("GPG signed, but no passphrase record was saved. Set pinentry-program to pfw.exe, select Remember in the prompt, and try again.".into())
            }
        }
        (Ok(()), Err(error)) => Err(format!(
            "GPG signed, but local records could not be checked: {error}"
        )),
        (Err(error), Ok(records)) => {
            if records.contains(grip) {
                match rollback_record(dir, grip, preserve_hello) {
                    Ok(()) => Err(format!(
                        "{error}\nThe newly saved passphrase record was removed."
                    )),
                    Err(rollback) => Err(format!("{error}\nRollback failed: {rollback}")),
                }
            } else {
                Err(error)
            }
        }
        (Err(error), Err(list_error)) => Err(format!(
            "{error}\nLocal records could not be checked: {list_error}"
        )),
    }
}

fn rollback_record(dir: &Path, grip: &str, preserve_hello: bool) -> Result<(), String> {
    let records =
        manage::entries(dir).map_err(|error| format!("Cannot inspect local records: {error}"))?;
    if !records.contains(grip) {
        return Ok(());
    }
    manage::remove(&dir.join(grip), !preserve_hello, hello::delete_key)
        .map_err(|error| format!("Cannot remove the new record: {error}"))?;
    Ok(())
}

fn rollback_new_records(dir: &Path, before: &BTreeSet<String>) -> Result<usize, String> {
    let after =
        manage::entries(dir).map_err(|error| format!("Cannot inspect local records: {error}"))?;
    let mut removed = 0;
    let mut errors = Vec::new();
    for grip in after.difference(before) {
        match manage::remove(&dir.join(grip), true, hello::delete_key) {
            Ok(_) => removed += 1,
            Err(error) => errors.push(format!("{grip}: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(removed)
    } else {
        Err(format!(
            "Could not remove new record(s): {}",
            errors.join("; ")
        ))
    }
}

fn forget_action(dir: &Path, grip: &str) -> Result<String, String> {
    let records =
        manage::entries(dir).map_err(|error| format!("Cannot inspect local records: {error}"))?;
    if !records.contains(grip) {
        return Err(format!("No saved passphrase record exists for {grip}."));
    }
    manage::remove(&dir.join(grip), false, hello::delete_key)
        .map_err(|error| format!("Cannot forget the saved passphrase: {error}"))?;
    Ok("Saved passphrase forgotten. Keep your original GPG passphrase for the next prompt.".into())
}

fn remove_hello_action(dir: &Path, grip: &str) -> Result<String, String> {
    let records =
        manage::entries(dir).map_err(|error| format!("Cannot inspect local records: {error}"))?;
    if records.contains(grip) {
        let outcome =
            manage::remove(&dir.join(grip), true, hello::delete_key).map_err(|error| {
                format!("Cannot remove the saved record and Windows Hello key: {error}")
            })?;
        return Ok(match outcome {
            manage::HelloRemoval::Removed => {
                "Saved passphrase record and Windows Hello key removed.".into()
            }
            manage::HelloRemoval::NotFound => {
                "Saved passphrase record removed; no matching Windows Hello key was found.".into()
            }
            manage::HelloRemoval::NotRequested => unreachable!(),
        });
    }
    match hello::delete_key(grip)
        .map_err(|error| format!("Cannot remove Windows Hello key: {error}"))?
    {
        true => Ok("Unused Windows Hello key removed.".into()),
        false => Ok(
            "No saved passphrase record or Windows Hello key was found for this keygrip.".into(),
        ),
    }
}

fn delete_gpg_action(
    gpg: &Gpg,
    dir: &Path,
    primary_fingerprint: &str,
    primary_key_id: &str,
    grips: &[String],
) -> Result<String, String> {
    gpg.delete_key(primary_fingerprint)
        .map_err(|error| format!("Cannot delete GPG key: {error}"))?;
    let entries = match manage::entries(dir) {
        Ok(entries) => entries,
        Err(error) => {
            return Err(format!(
                "GPG key {primary_key_id} was deleted, but local records could not be listed: {error}"
            ));
        }
    };
    let mut errors = Vec::new();
    for grip in grips {
        if entries.contains(grip) {
            if let Err(error) = manage::remove(&dir.join(grip), true, hello::delete_key) {
                errors.push(format!("{grip}: {error}"));
            }
        } else if let Err(error) = hello::delete_key(grip) {
            errors.push(format!("{grip}: {error}"));
        }
    }
    if errors.is_empty() {
        Ok(format!(
            "GPG key {primary_key_id} deleted; its saved records and Windows Hello keys were cleaned up."
        ))
    } else {
        Err(format!(
            "GPG key {primary_key_id} was deleted, but local cleanup failed:\n{}",
            errors.join("\n")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpg::SecretKey;
    use ratatui::{Terminal, backend::TestBackend};

    fn app_with_key() -> App {
        let mut table = TableState::default();
        table.select(Some(0));
        App {
            gpg: Gpg::for_test(),
            dir: PathBuf::from("target/pfw-tui-test"),
            rows: vec![KeyRow {
                key: SecretKey {
                    fingerprint: "A".repeat(40),
                    primary_fingerprint: "A".repeat(40),
                    key_id: "1111222233334444".into(),
                    grip: "B".repeat(40),
                    uid: "Teszt Elek <teszt@example.invalid>".into(),
                    algorithm: "ed25519".into(),
                    capabilities: "scSC".into(),
                    primary: true,
                },
                record: true,
                hello: HelloStatus::Present,
            }],
            table,
            mode: Mode::Normal,
            status: "Ready".into(),
            status_error: false,
            running: true,
        }
    }

    fn render(app: &mut App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<Vec<_>>()
            .join("")
    }

    #[test]
    fn draws_table_details_and_modals() {
        let mut app = app_with_key();
        for (width, height) in [(120, 32), (80, 24)] {
            let screen = render(&mut app, width, height);
            assert!(screen.contains("pfw tui"));
            assert!(screen.contains("1111222233334444"));
            assert!(screen.contains("Teszt Elek"));
            assert!(screen.contains("State record saved"));
            assert!(screen.contains("Windows Hello key present"));
            assert!(screen.contains("f forget saved"));
            assert!(screen.contains("x remove record + Hello"));
            assert!(!screen.contains("a/Enter associate"));
        }

        app.mode = Mode::Help;
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Help"));
        assert!(screen.contains("Associate the selected signing key"));

        app.mode = Mode::NewKey {
            name: "Teszt Elek".into(),
            name_suggestions: vec!["Teszt Elek".into()],
            email_suggestions: vec![
                "configured@example.invalid".into(),
                "other@example.invalid".into(),
            ],
            email_custom: String::new(),
            email: "uj@example.invalid".into(),
            key_type: KeyType::Rsa4096Encrypt,
            expiry_preset: ExpiryPreset::Year1,
            expiry_custom: String::new(),
            focus: NewKeyField::Algorithm,
            error: None,
        };
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("New GPG key"));
        assert!(screen.contains("Teszt Elek"));
        assert!(screen.contains("uj@example.invalid"));
        assert!(screen.contains("RSA 4096 + RSA encryption"));
        assert!(screen.contains("RSA 4096 signing"));
        assert!(screen.contains("30 days"));
        assert!(screen.contains("3 months"));
        assert!(screen.contains("6 months"));
        assert!(screen.contains("1 year"));
        assert!(screen.contains("Custom"));
        assert!(screen.contains("Key type"));
        assert!(screen.contains(&format!("{RECOMMENDED_ICON} recommended")));
        assert!(!screen.contains("Introduced:"));
        assert!(!screen.contains("Recommended:"));
        let small = render(&mut app, 80, 24);
        assert!(small.contains("New GPG key"));
        assert!(small.contains("uj@example.invalid"));
        assert!(small.contains("RSA 4096 signing"));
        assert!(small.contains("Enter: next / create"));

        app.mode = Mode::InputConfirm {
            action: Action::Forget {
                grip: "B".repeat(40),
            },
            title: "Delete GPG key".into(),
            body: "Delete primary?".into(),
            expected: "1111222233334444".into(),
            input: "1111".into(),
            mismatch: true,
        };
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Expected key ID: 1111222233334444"));
        assert!(screen.contains("Key ID does not match"));

        app.mode = Mode::Confirm {
            action: Action::Forget {
                grip: "B".repeat(40),
            },
            title: "Confirm".into(),
            body: "Delete record?".into(),
        };
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Confirm"));
        assert!(screen.contains("Delete record?"));

        app.mode = Mode::Message {
            title: "Error".into(),
            text: "Something failed".into(),
            retry: None,
        };
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Something failed"));
        assert!(!screen.contains("r: retry"));

        app.mode = Mode::Message {
            title: "Action failed".into(),
            text: "Bad passphrase".into(),
            retry: Some(Action::CreateKey {
                name: "Teszt Elek".into(),
                email: "uj@example.invalid".into(),
                expiry: "1y".into(),
                key_type: KeyType::default(),
            }),
        };
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Bad passphrase"));
        assert!(screen.contains("r: retry"));
    }

    fn bottom_row(screen: &str, width: u16) -> String {
        let chars = screen.chars().collect::<Vec<_>>();
        let start = chars.len().saturating_sub(width as usize);
        chars[start..].iter().collect()
    }

    #[test]
    fn footer_stays_single_line_with_version_at_right() {
        let mut app = app_with_key();
        app.status = "Loaded 1 key(s).".into();
        let version = format!("v{}", crate::VERSION);
        for (width, height) in [(120, 32), (80, 24)] {
            let screen = render(&mut app, width, height);
            let bottom = bottom_row(&screen, width);
            assert!(bottom.ends_with(&version));
            assert!(bottom.contains("Loaded 1 key(s)."));
        }

        app.mode = Mode::Publish(PublishState {
            key: PublishKey {
                fingerprint: "A".repeat(40),
                key_id: "1111222233334444".into(),
                uid: "Teszt Elek <teszt@example.invalid>".into(),
            },
            public_key:
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\nKEY\n-----END PGP PUBLIC KEY BLOCK-----\n"
                    .into(),
            selected: 0,
            service: None,
            scroll: 0,
            status: Some(("Public key copied to clipboard.".into(), false)),
        });
        let screen = render(&mut app, 80, 24);
        let bottom = bottom_row(&screen, 80);
        assert!(bottom.ends_with(&version));
        assert!(bottom.contains("Public key copied"));
    }

    #[test]
    fn parses_and_cycles_configured_names() {
        let parsed = parse_configured_names("Teszt Elek\0Second Name\0Teszt Elek\0Bad\nName\0");
        assert_eq!(parsed, ["Teszt Elek", "Second Name"]);
        assert_eq!(name_options(&parsed), ["Teszt Elek", "Second Name", ""]);

        let mut name = String::new();
        cycle_name_option(&mut name, &parsed, true);
        assert_eq!(name, "Teszt Elek");
        cycle_name_option(&mut name, &parsed, true);
        assert_eq!(name, "Second Name");
        cycle_name_option(&mut name, &parsed, true);
        assert_eq!(name, "");
        cycle_name_option(&mut name, &parsed, false);
        assert_eq!(name, "Second Name");
        cycle_name_option(&mut name, &parsed, false);
        assert_eq!(name, "Teszt Elek");

        name = "Custom Name".into();
        cycle_name_option(&mut name, &parsed, true);
        assert_eq!(name, "Teszt Elek");
        name = "Custom Name".into();
        cycle_name_option(&mut name, &parsed, false);
        assert_eq!(name, "Second Name");

        let mut app = app_with_key();
        app.mode = Mode::NewKey {
            name: String::new(),
            name_suggestions: parsed,
            email: String::new(),
            email_suggestions: Vec::new(),
            email_custom: String::new(),
            key_type: KeyType::default(),
            expiry_preset: ExpiryPreset::Year1,
            expiry_custom: String::new(),
            focus: NewKeyField::Name,
            error: None,
        };
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("Name choices (←/→):"));
        assert!(screen.contains("Teszt Elek"));
        assert!(screen.contains("Second Name"));
        assert!(screen.contains("> Custom"));
        assert!(screen.contains(&format!("{RECOMMENDED_ICON} recommended")));
    }

    #[test]
    fn parses_and_cycles_configured_emails() {
        let parsed = parse_configured_emails(
            "first@example.invalid\0second@example.invalid\0first@example.invalid\0not-an-email\0",
        );
        assert_eq!(parsed, ["first@example.invalid", "second@example.invalid"]);

        let custom = "custom@example.invalid";
        assert_eq!(
            email_options(&parsed, custom),
            [
                "first@example.invalid",
                "second@example.invalid",
                custom,
                ""
            ]
        );
        assert_eq!(
            email_options(&parsed, "first@example.invalid"),
            ["first@example.invalid", "second@example.invalid", ""]
        );

        let mut email = String::new();
        cycle_email_option(&mut email, &parsed, custom, true);
        assert_eq!(email, "first@example.invalid");
        cycle_email_option(&mut email, &parsed, custom, true);
        assert_eq!(email, "second@example.invalid");
        cycle_email_option(&mut email, &parsed, custom, true);
        assert_eq!(email, custom);
        cycle_email_option(&mut email, &parsed, custom, true);
        assert_eq!(email, "");
        cycle_email_option(&mut email, &parsed, custom, true);
        assert_eq!(email, "first@example.invalid");
        cycle_email_option(&mut email, &parsed, custom, false);
        assert_eq!(email, "");
        cycle_email_option(&mut email, &parsed, custom, false);
        assert_eq!(email, custom);
        cycle_email_option(&mut email, &parsed, custom, false);
        assert_eq!(email, "second@example.invalid");

        email = custom.into();
        cycle_email_option(&mut email, &[], custom, true);
        assert_eq!(email, "");
        cycle_email_option(&mut email, &[], custom, true);
        assert_eq!(email, custom);

        let mut app = app_with_key();
        app.mode = Mode::NewKey {
            name: String::new(),
            name_suggestions: Vec::new(),
            email: String::new(),
            email_suggestions: parsed,
            email_custom: custom.into(),
            key_type: KeyType::default(),
            expiry_preset: ExpiryPreset::Year1,
            expiry_custom: String::new(),
            focus: NewKeyField::Email,
            error: None,
        };
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("Email choices (←/→):"));
        assert!(screen.contains("first@example.invalid"));
        assert!(screen.contains("second@example.invalid"));
        assert!(screen.contains(custom));
        assert!(screen.contains("(empty)"));
        assert!(!screen.contains("first@example.invalid  second@example.invalid"));
    }

    #[test]
    fn expiry_presets_cycle_and_default_to_one_year() {
        assert_eq!(ExpiryPreset::default(), ExpiryPreset::Year1);
        assert_eq!(
            ExpiryPreset::ALL.map(ExpiryPreset::label),
            ["30 days", "3 months", "6 months", "1 year", "Custom"]
        );
        assert_eq!(
            ExpiryPreset::ALL.map(ExpiryPreset::value),
            [Some("30d"), Some("3m"), Some("6m"), Some("1y"), None]
        );
        assert_eq!(ExpiryPreset::Year1.next(), ExpiryPreset::Custom);
        assert_eq!(ExpiryPreset::Year1.previous(), ExpiryPreset::Months6);
        assert_eq!(ExpiryPreset::Custom.next(), ExpiryPreset::Days30);
        assert_eq!(ExpiryPreset::Days30.previous(), ExpiryPreset::Custom);

        let mut app = app_with_key();
        app.mode = Mode::NewKey {
            name: "Teszt Elek".into(),
            name_suggestions: Vec::new(),
            email: "teszt@example.invalid".into(),
            email_suggestions: Vec::new(),
            email_custom: String::new(),
            key_type: KeyType::default(),
            expiry_preset: ExpiryPreset::Custom,
            expiry_custom: "2027-12-31".into(),
            focus: NewKeyField::Expiry,
            error: None,
        };
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("Custom expiry: > 2027-12-31_"));
    }

    #[test]
    fn subkeys_show_parent_and_cannot_be_deleted() {
        let mut app = app_with_key();
        app.rows.push(KeyRow {
            key: SecretKey {
                fingerprint: "C".repeat(40),
                primary_fingerprint: "A".repeat(40),
                key_id: "5555666677778888".into(),
                grip: "D".repeat(40),
                uid: "Teszt Elek <teszt@example.invalid>".into(),
                algorithm: "cv25519".into(),
                capabilities: "e".into(),
                primary: false,
            },
            record: false,
            hello: HelloStatus::Absent,
        });
        app.table.select(Some(1));
        let hints = app.footer_hints();
        assert!(!hints.iter().any(|(key, _)| *key == "d"));
        for (width, height) in [(120, 32), (80, 24)] {
            let screen = render(&mut app, width, height);
            assert!(screen.contains("Parent"));
            assert!(screen.contains(&"A".repeat(40)));
        }
        app.begin_delete_gpg();
        assert!(matches!(app.mode, Mode::Normal));
        assert!(app.status_error);
        assert!(app.status.contains("primary key row"));
    }

    #[test]
    fn publish_menu_lists_services_and_guides() {
        let mut app = app_with_key();
        assert!(app.footer_hints().contains(&("p", "publish key")));
        app.mode = Mode::Publish(PublishState {
            key: PublishKey {
                fingerprint: "A".repeat(40),
                key_id: "1111222233334444".into(),
                uid: "Teszt Elek <teszt@example.invalid>".into(),
            },
            public_key:
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\nKEY\n-----END PGP PUBLIC KEY BLOCK-----\n"
                    .into(),
            selected: 0,
            service: None,
            scroll: 0,
            status: None,
        });
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Publish GPG key"));
        assert!(screen.contains("GitHub"));
        assert!(screen.contains("GitLab"));
        assert!(screen.contains("existing and newly created"));
        assert!(screen.contains(&"A".repeat(40)));

        let press = |app: &mut App, code: KeyCode| {
            let Mode::Publish(state) = std::mem::replace(&mut app.mode, Mode::Normal) else {
                panic!("expected publish mode");
            };
            app.handle_publish(state, code);
        };
        assert_eq!(
            PublishService::GitHub.email_url(),
            "https://github.com/settings/emails"
        );
        assert_eq!(
            PublishService::GitLab.email_url(),
            "https://gitlab.com/-/profile/emails"
        );

        press(&mut app, KeyCode::Enter);
        let screen = render(&mut app, 120, 50);
        assert!(screen.contains("GitHub"));
        assert!(screen.contains("https://github.com/settings/gpg/new"));
        assert!(screen.contains("SSH and GPG keys"));
        assert!(screen.contains("https://github.com/settings/emails"));
        assert!(screen.contains("email settings"));
        assert!(screen.contains("user.signingkey"));
        assert!(screen.contains("git log --show-signature -1"));
        assert!(screen.contains("gh upload"));
        assert!(screen.contains("copy public key"));

        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        let screen = render(&mut app, 120, 50);
        assert!(screen.contains("GitLab"));
        assert!(screen.contains("https://gitlab.com/-/user_settings/gpg_keys"));
        assert!(screen.contains("https://gitlab.com/-/profile/emails"));
        assert!(screen.contains("Edit profile"));
        assert!(screen.contains("user.signingkey"));
        assert!(screen.contains("email settings"));
        assert!(!screen.contains("gh upload"));
    }

    #[test]
    fn publish_warns_for_noreply_email_mismatch() {
        let key = |email: &str| PublishKey {
            fingerprint: "A".repeat(40),
            key_id: "1111222233334444".into(),
            uid: format!("Teszt Elek <{email}>"),
        };
        let github_noreply = key("123+teszt@users.noreply.github.com");
        assert!(
            PublishService::GitHub
                .warning_marker(&github_noreply)
                .is_none()
        );
        assert_eq!(
            PublishService::GitLab.warning_marker(&github_noreply),
            Some("■")
        );
        assert!(
            PublishService::GitLab
                .email_warning(&github_noreply)
                .unwrap()
                .contains("GitLab cannot verify it")
        );

        let gitlab_noreply = key("teszt@users.noreply.gitlab.com");
        assert_eq!(
            PublishService::GitHub.warning_marker(&gitlab_noreply),
            Some("!")
        );
        assert!(
            PublishService::GitLab
                .warning_marker(&gitlab_noreply)
                .is_none()
        );

        let other_noreply = key("no-reply@example.com");
        assert_eq!(
            PublishService::GitHub.warning_marker(&other_noreply),
            Some("!")
        );
        assert_eq!(
            PublishService::GitLab.warning_marker(&other_noreply),
            Some("■")
        );

        let make_state = |key: PublishKey| PublishState {
            key,
            public_key:
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\nKEY\n-----END PGP PUBLIC KEY BLOCK-----\n"
                    .into(),
            selected: 0,
            service: None,
            scroll: 0,
            status: None,
        };
        let press = |app: &mut App, code: KeyCode| {
            let Mode::Publish(state) = std::mem::replace(&mut app.mode, Mode::Normal) else {
                panic!("expected publish mode");
            };
            app.handle_publish(state, code);
        };

        let mut app = app_with_key();
        app.mode = Mode::Publish(make_state(github_noreply));
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("GitLab ■"));
        assert!(!screen.contains("GitHub !"));
        assert!(screen.contains("WARNING:"));
        assert!(screen.contains("GitHub no-reply"));
        assert!(screen.contains("GitLab cannot verify it"));
        assert!(screen.contains("still works"));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        let screen = render(&mut app, 120, 50);
        assert!(screen.contains("WARNING:"));
        assert!(screen.contains("GitLab cannot verify it"));
        assert!(screen.contains("user.signingkey"));
        assert!(screen.contains("https://gitlab.com/-/user_settings/gpg_keys"));

        app.mode = Mode::Publish(make_state(gitlab_noreply));
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("GitHub !"));
        assert!(!screen.contains("GitLab ■"));
        assert!(screen.contains("GitLab no-reply"));
        assert!(screen.contains("GitHub cannot verify it"));
        press(&mut app, KeyCode::Enter);
        let screen = render(&mut app, 120, 50);
        assert!(screen.contains("WARNING:"));
        assert!(screen.contains("https://github.com/settings/gpg/new"));

        app.mode = Mode::Publish(make_state(other_noreply));
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("GitHub !"));
        assert!(screen.contains("GitLab ■"));
    }

    #[test]
    fn footer_hints_follow_selected_key_capabilities() {
        let mut app = app_with_key();
        let hints = app.footer_hints();
        assert!(hints.contains(&("f", "forget saved")));
        assert!(hints.contains(&("x", "remove record + Hello")));
        assert!(hints.contains(&("d", "delete GPG key")));
        assert!(!hints.iter().any(|(key, _)| *key == "a/Enter"));
        assert!(!hints.iter().any(|(key, _)| *key == "↑↓"));

        app.rows[0].record = false;
        app.rows[0].hello = HelloStatus::Absent;
        let hints = app.footer_hints();
        assert!(hints.contains(&("a/Enter", "associate")));
        assert!(!hints.iter().any(|(key, _)| matches!(*key, "f" | "x")));

        app.rows[0].hello = HelloStatus::Present;
        let hints = app.footer_hints();
        assert!(hints.contains(&("a/Enter", "associate")));
        assert!(hints.contains(&("x", "remove Hello key")));

        app.rows[0].key.capabilities = "cESC".into();
        app.rows[0].hello = HelloStatus::Absent;
        let hints = app.footer_hints();
        assert!(
            !hints
                .iter()
                .any(|(key, _)| matches!(*key, "a/Enter" | "f" | "x"))
        );
        assert!(hints.contains(&("d", "delete GPG key")));

        app.rows[0].record = true;
        let hints = app.footer_hints();
        assert!(hints.contains(&("f", "forget saved")));
        assert!(hints.contains(&("x", "remove saved record")));
        assert!(!hints.iter().any(|(key, _)| *key == "a/Enter"));

        app.rows.push(app.rows[0].clone());
        let hints = app.footer_hints();
        assert!(hints.contains(&("↑↓", "select")));

        app.rows.clear();
        app.table.select(None);
        let hints = app.footer_hints();
        for key in ["a/Enter", "f", "x", "d", "↑↓"] {
            assert!(!hints.iter().any(|(hint, _)| *hint == key));
        }
        assert!(hints.contains(&("n", "new key")));
        assert!(hints.contains(&("r", "refresh")));
        assert!(hints.contains(&("?", "help")));
        assert!(hints.contains(&("q", "quit")));
    }

    #[test]
    fn modal_and_publish_styles_use_accent_colors() {
        let label = style_modal_line("Name:", &Mode::Help);
        assert_eq!(label.style.fg, Some(Color::Magenta));
        let input = style_modal_line("> Teszt_", &Mode::Help);
        assert_eq!(input.spans[0].style.fg, Some(Color::Yellow));
        assert_eq!(input.spans[1].style.fg, Some(Color::Cyan));
        assert_eq!(input.spans[2].style.fg, Some(Color::Yellow));
        let error = style_modal_line("Error: failed", &Mode::Help);
        assert_eq!(error.style.fg, Some(Color::Red));
        let warning = style_modal_line("WARNING: no-reply", &Mode::Help);
        assert_eq!(warning.style.fg, Some(Color::Yellow));
        let help = style_modal_line("a / Enter  Associate key", &Mode::Help);
        assert_eq!(help.spans[0].style.fg, Some(Color::Magenta));
        assert_eq!(help.spans[1].style.fg, Some(Color::White));
        let step = style_publish_guide_line("1. Configure Git signing");
        assert_eq!(step.spans[0].style.fg, Some(Color::Magenta));
        assert_eq!(step.spans[1].style.fg, Some(Color::Green));
        let url = style_publish_guide_line("   https://github.com/settings/gpg/new");
        assert_eq!(url.style.fg, Some(Color::Cyan));
        assert!(url.style.add_modifier.contains(Modifier::UNDERLINED));
        let command = style_publish_guide_line("   git config --global commit.gpgsign true");
        assert_eq!(command.style.fg, Some(Color::Cyan));
        let value = style_publish_guide_line("Selected key: Teszt Elek <teszt@example.invalid>");
        assert_eq!(value.spans[0].style.fg, Some(Color::Magenta));
        assert_eq!(value.spans[1].style.fg, Some(Color::Cyan));
    }
}
