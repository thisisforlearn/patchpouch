//! Sending a finished package to the developer, two easy ways:
//!
//! - **Email.** If direct sending is set up (`patchpouch connect`), the
//!   package is mailed as an attachment with lettre over SMTP (password in
//!   the OS keyring, never in project files). Otherwise the person's own
//!   mail app is opened with a prefilled `mailto:` draft and they attach
//!   the zip themselves: zero setup, works with any mailbox.
//! - **WhatsApp.** A `wa.me` link with the message prefilled is opened in
//!   the browser or desktop app; the person picks the contact and attaches
//!   the zip themselves. Free, personal number, zero setup.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use dialoguer::{Confirm, Input, Password, Select};

use crate::model::{Config, SmtpSettings};
use crate::project::{load_config, save_config};
use crate::util::{pretty_path, sanitize_text, shorten};

const KEYRING_SERVICE: &str = "patchpouch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendChannel {
    Email,
    WhatsApp,
}

impl SendChannel {
    pub fn label(self) -> &'static str {
        match self {
            SendChannel::Email => "email",
            SendChannel::WhatsApp => "WhatsApp",
        }
    }
}

impl std::str::FromStr for SendChannel {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "email" => Ok(Self::Email),
            "whatsapp" => Ok(Self::WhatsApp),
            other => Err(format!("unknown channel '{other}' (use email or whatsapp)")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SendOptions {
    pub pack: PathBuf,
    /// Address or phone number overriding the saved contact.
    pub to: Option<String>,
    pub channel: Option<SendChannel>,
    pub from_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendMethod {
    /// Opened the user's mail app with a prefilled draft.
    MailApp,
    /// Sent directly over SMTP.
    DirectSmtp,
    /// Opened WhatsApp with a prefilled message.
    WhatsAppLink,
}

#[derive(Debug, Clone)]
pub struct SendReport {
    pub channel: SendChannel,
    pub recipient: String,
    pub method: SendMethod,
}

pub fn validate_email(addr: &str) -> Result<String> {
    let addr = addr.trim();
    let ok = !addr.is_empty()
        && !addr.chars().any(|c| c.is_whitespace() || c.is_control())
        && addr.matches('@').count() == 1
        && addr
            .split('@')
            .next()
            .map(|local| !local.is_empty())
            .unwrap_or(false)
        && addr
            .split('@')
            .nth(1)
            .map(|domain| {
                domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
            })
            .unwrap_or(false);
    if !ok {
        bail!("'{addr}' does not look like an email address");
    }
    Ok(addr.to_string())
}

pub fn normalize_phone(input: &str) -> Result<String> {
    let mut digits = String::new();
    for ch in input.chars() {
        match ch {
            '0'..='9' => digits.push(ch),
            '+' | ' ' | '-' | '(' | ')' | '.' => {}
            _ => bail!("'{input}' has characters that are not allowed in a phone number"),
        }
    }
    if !(7..=15).contains(&digits.len()) {
        bail!(
            "'{input}' does not look like an international phone number (country code plus number)"
        );
    }
    Ok(digits)
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn build_mailto(to: &str, subject: &str, body: &str) -> String {
    format!(
        "mailto:{to}?subject={}&body={}",
        url_encode(subject),
        url_encode(body)
    )
}

pub fn build_whatsapp_url(phone_digits: &str, message: &str) -> String {
    format!("https://wa.me/{phone_digits}?text={}", url_encode(message))
}

pub fn resolve_recipient(
    channel: SendChannel,
    config: &Config,
    override_to: Option<&str>,
) -> Result<String> {
    match channel {
        SendChannel::Email => {
            if let Some(to) = override_to {
                return validate_email(to);
            }
            if let Some(email) = &config.contact_email {
                return validate_email(email);
            }
            if let Some(smtp) = &config.smtp {
                if smtp.username.contains('@') {
                    return validate_email(&smtp.username);
                }
            }
            bail!("no email address saved; run 'patchpouch connect' or pass --to <address>")
        }
        SendChannel::WhatsApp => {
            if let Some(to) = override_to {
                return normalize_phone(to);
            }
            if let Some(phone) = &config.contact_whatsapp {
                return normalize_phone(phone);
            }
            bail!("no WhatsApp number saved; run 'patchpouch connect' or pass --to <number>")
        }
    }
}

fn available_channels(config: &Config) -> Vec<SendChannel> {
    let mut out = Vec::new();
    if config.contact_email.is_some()
        || config
            .smtp
            .as_ref()
            .map(|s| s.username.contains('@'))
            .unwrap_or(false)
    {
        out.push(SendChannel::Email);
    }
    if config.contact_whatsapp.is_some() {
        out.push(SendChannel::WhatsApp);
    }
    out
}

fn resolve_channel(
    explicit: Option<SendChannel>,
    config: &Config,
    override_to: Option<&str>,
) -> Result<(SendChannel, String)> {
    if let Some(channel) = explicit {
        let recipient = resolve_recipient(channel, config, override_to)?;
        return Ok((channel, recipient));
    }
    if let Some(to) = override_to {
        let channel = if to.contains('@') {
            SendChannel::Email
        } else {
            SendChannel::WhatsApp
        };
        let recipient = resolve_recipient(channel, config, Some(to))?;
        return Ok((channel, recipient));
    }
    let available = available_channels(config);
    match available.as_slice() {
        [only] => {
            let recipient = resolve_recipient(*only, config, None)?;
            Ok((*only, recipient))
        }
        [] => bail!("no contact saved yet; run 'patchpouch connect' to set one up"),
        _ => {
            if !std::io::stdin().is_terminal() {
                bail!("both email and WhatsApp are saved; pass --email or --whatsapp");
            }
            let choice = Select::new()
                .with_prompt("Send by which way?")
                .items(&["Email", "WhatsApp"])
                .default(0)
                .interact()?;
            let channel = if choice == 0 {
                SendChannel::Email
            } else {
                SendChannel::WhatsApp
            };
            let recipient = resolve_recipient(channel, config, None)?;
            Ok((channel, recipient))
        }
    }
}

fn open_url(url: &str) -> Result<()> {
    #[cfg(windows)]
    let status = Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .status()
        .context("could not open the link (rundll32 not found)")?;
    #[cfg(target_os = "macos")]
    let status = Command::new("open")
        .arg(url)
        .status()
        .context("could not run 'open'")?;
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let status = Command::new("xdg-open")
        .arg(url)
        .status()
        .context("could not run xdg-open; open this link in your browser instead")?;
    if !status.success() {
        bail!("your system refused to open the link");
    }
    Ok(())
}

fn save_credential(username: &str, password: &str) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, username)
        .context("could not access the system keyring")?;
    entry
        .set_password(password)
        .context("could not save the password in the system keyring")?;
    Ok(())
}

fn load_credential(username: &str) -> Result<String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, username)
        .context("could not access the system keyring")?;
    entry
        .get_password()
        .context("no saved password found; run 'patchpouch connect' to set direct sending up again")
}

#[allow(clippy::too_many_arguments)]
fn send_smtp_email(
    settings: &SmtpSettings,
    password: &str,
    from_addr: &str,
    from_name: Option<&str>,
    to: &str,
    subject: &str,
    body: &str,
    attachment: Option<&Path>,
) -> Result<()> {
    use lettre::message::Mailbox;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{Message, SmtpTransport, Transport};

    let from_mailbox: Mailbox = match from_name {
        Some(name) if !name.trim().is_empty() => format!("{} <{}>", sanitize_text(name), from_addr)
            .parse()
            .with_context(|| format!("'{from_addr}' is not a usable sender address"))?,
        _ => from_addr
            .parse()
            .with_context(|| format!("'{from_addr}' is not a usable sender address"))?,
    };
    let to_mailbox: Mailbox = to
        .parse()
        .with_context(|| format!("'{to}' is not a usable recipient address"))?;

    let builder = Message::builder()
        .from(from_mailbox)
        .to(to_mailbox)
        .subject(subject.to_string());
    let message = match attachment {
        Some(path) => {
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "package.zip".to_string());
            let bytes = std::fs::read(path)
                .with_context(|| format!("could not read {}", path.display()))?;
            if bytes.len() > 25 * 1024 * 1024 {
                eprintln!(
                    "warning: {} is {} and many mail servers reject attachments over 25 MB",
                    file_name,
                    crate::util::human_bytes(bytes.len() as u64)
                );
            }
            let content_type = lettre::message::header::ContentType::parse("application/zip")
                .map_err(|e| anyhow::anyhow!("could not set the attachment type: {e}"))?;
            let part = lettre::message::Attachment::new(file_name).body(bytes, content_type);
            builder
                .multipart(
                    lettre::message::MultiPart::mixed()
                        .singlepart(lettre::message::SinglePart::plain(body.to_string()))
                        .singlepart(part),
                )
                .map_err(|e| anyhow::anyhow!("could not build the email: {e}"))?
        }
        None => builder
            .body(body.to_string())
            .map_err(|e| anyhow::anyhow!("could not build the email: {e}"))?,
    };

    let credentials = Credentials::new(settings.username.clone(), password.to_string());
    let mailer = SmtpTransport::starttls_relay(&settings.host)
        .map_err(|e| anyhow::anyhow!("could not reach {}:{} ({e})", settings.host, settings.port))?
        .port(settings.port)
        .credentials(credentials)
        .build();
    mailer
        .send(&message)
        .map_err(|e| anyhow::anyhow!("the mail server refused the email: {e}"))?;
    Ok(())
}

/// Send (or open the right app for) a finished package.
pub fn send_package(root: &Path, opts: &SendOptions) -> Result<SendReport> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not open {}", root.display()))?;
    let config = load_config(&root)?.context(
        "this folder is not set up yet; unzip a share file (or run 'patchpouch init') first",
    )?;
    if !opts.pack.is_file() {
        bail!("package {} does not exist", opts.pack.display());
    }
    let pack_abs = opts
        .pack
        .canonicalize()
        .with_context(|| format!("could not open {}", opts.pack.display()))?;
    let file_name = pack_abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "package.zip".to_string());

    let manifest = crate::merge::read_manifest(&pack_abs).ok();
    let sender_label = opts
        .from_name
        .clone()
        .or_else(|| manifest.as_ref().and_then(|m| m.sender.clone()))
        .or_else(|| config.peer_name.clone())
        .unwrap_or_else(|| "a contributor".to_string());
    let sender_label = shorten(&sender_label, 80);
    let note = manifest.as_ref().and_then(|m| m.message.clone());

    let (channel, recipient) = resolve_channel(opts.channel, &config, opts.to.as_deref())?;
    println!(
        "Sending {} by {} to {}.",
        file_name,
        channel.label(),
        recipient
    );

    match channel {
        SendChannel::Email => {
            let subject = format!("PatchPouch changes from {sender_label}");
            let mut body =
                String::from("Hi,\n\nI attached a PatchPouch package with my changes.\n");
            if let Some(note) = &note {
                body.push_str(&format!("\nMy note: {}\n", sanitize_text(note)));
            }
            body.push_str(&format!(
                "\nFile: {file_name}\nMerge it with: patchpouch merge {file_name} --into .\n"
            ));
            if let Some(smtp) = &config.smtp {
                let password = load_credential(&smtp.username)?;
                let from_addr = if smtp.username.contains('@') {
                    smtp.username.clone()
                } else {
                    config
                        .contact_email
                        .clone()
                        .context("set your own email in 'patchpouch connect' for direct sending")?
                };
                send_smtp_email(
                    smtp,
                    &password,
                    &from_addr,
                    Some(&sender_label),
                    &recipient,
                    &subject,
                    &body,
                    Some(&pack_abs),
                )?;
                println!("Email sent to {recipient} with {file_name} attached.");
                Ok(SendReport {
                    channel,
                    recipient,
                    method: SendMethod::DirectSmtp,
                })
            } else {
                let url = build_mailto(&recipient, &subject, &body);
                open_url(&url)?;
                println!(
                    "Your mail app should be open with the message ready.\n\
                     Attach the file {} and press Send.",
                    pretty_path(&pack_abs)
                );
                Ok(SendReport {
                    channel,
                    recipient,
                    method: SendMethod::MailApp,
                })
            }
        }
        SendChannel::WhatsApp => {
            let mut message = format!(
                "Hi, here is my PatchPouch package ({file_name}) with my changes. Please merge it with: patchpouch merge {file_name} --into ."
            );
            if let Some(note) = &note {
                message.push_str(&format!(" My note: {}", sanitize_text(&shorten(note, 300))));
            }
            let url = build_whatsapp_url(&recipient, &message);
            open_url(&url)?;
            println!(
                "WhatsApp should be open with the message ready.\n\
                 Pick the contact if needed, tap attach, and choose {}",
                pretty_path(&pack_abs)
            );
            Ok(SendReport {
                channel,
                recipient,
                method: SendMethod::WhatsAppLink,
            })
        }
    }
}

fn smtp_preset(email: &str) -> Option<(&'static str, &'static str, u16)> {
    let domain = email.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
    match domain.as_str() {
        "gmail.com" | "googlemail.com" => Some(("smtp.gmail.com", "smtp.gmail.com", 587)),
        "outlook.com" | "hotmail.com" | "live.com" | "msn.com" => {
            Some(("smtp-mail.outlook.com", "smtp-mail.outlook.com", 587))
        }
        "yahoo.com" | "yahoo.co.uk" | "yahoo.com.au" => {
            Some(("smtp.mail.yahoo.com", "smtp.mail.yahoo.com", 587))
        }
        "icloud.com" | "me.com" | "mac.com" => Some(("smtp.mail.me.com", "smtp.mail.me.com", 587)),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct SetupReport {
    pub contact_email: Option<String>,
    pub contact_whatsapp: Option<String>,
    pub smtp_configured: bool,
}

/// Guided setup: contacts (saved in this project, and inside future share
/// files) plus optional direct-email sending with the password kept in the
/// OS keyring.
pub fn setup_wizard(root: &Path) -> Result<SetupReport> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not open {}", root.display()))?;
    let mut config = load_config(&root)?.context(
        "this folder is not set up yet; run 'patchpouch init' (developer) or unzip a share file first",
    )?;

    println!("PatchPouch sending setup. Press Enter to keep the saved value or skip.\n");

    let email_default = config.contact_email.clone().unwrap_or_default();
    let email_input: String = Input::new()
        .with_prompt("Email address for packages (you, or replies to you)")
        .default(email_default)
        .allow_empty(true)
        .interact_text()?;
    if !email_input.trim().is_empty() {
        config.contact_email = Some(validate_email(email_input.trim())?);
    }

    let phone_default = config.contact_whatsapp.clone().unwrap_or_default();
    let phone_input: String = Input::new()
        .with_prompt("WhatsApp number with country code (e.g. 919876543210), Enter to skip")
        .default(phone_default)
        .allow_empty(true)
        .interact_text()?;
    if !phone_input.trim().is_empty() {
        config.contact_whatsapp = Some(normalize_phone(phone_input.trim())?);
    }

    let mut smtp_configured = config.smtp.is_some();
    let want_smtp = Confirm::new()
        .with_prompt("Also set up direct email sending (PatchPouch sends the email itself)?")
        .default(false)
        .interact()?;
    if want_smtp {
        let email_for_smtp = config
            .contact_email
            .clone()
            .context("enter your email address above first, direct sending needs it")?;
        let (host, port, username) = match smtp_preset(&email_for_smtp) {
            Some((_, preset_host, preset_port)) => {
                let use_preset = Confirm::new()
                    .with_prompt(format!(
                        "Use {preset_host}:{preset_port} for your mail provider?"
                    ))
                    .default(true)
                    .interact()?;
                if use_preset {
                    (preset_host.to_string(), preset_port, email_for_smtp.clone())
                } else {
                    prompt_smtp_custom(&email_for_smtp)?
                }
            }
            None => prompt_smtp_custom(&email_for_smtp)?,
        };
        let password: String = Password::new()
            .with_prompt(format!(
                "App password for {username} (hidden, stored in your system keyring)"
            ))
            .interact()?;
        if password.is_empty() {
            bail!("no password entered; direct sending was not set up");
        }
        let settings = SmtpSettings {
            host: host.clone(),
            port,
            username: username.clone(),
        };
        let from_addr = if username.contains('@') {
            username.clone()
        } else {
            email_for_smtp.clone()
        };
        println!("Testing the connection by sending a test email to {from_addr} ...");
        send_smtp_email(
            &settings,
            &password,
            &from_addr,
            Some("PatchPouch"),
            &from_addr,
            "PatchPouch test email",
            "This is a test from PatchPouch direct sending. It worked.\n",
            None,
        )?;
        save_credential(&username, &password)?;
        config.smtp = Some(settings);
        smtp_configured = true;
        println!("Direct email sending works and is saved.");
    }

    save_config(&root, &config)?;
    println!("\nSaved. Send a package any time with: patchpouch send <package.zip>");
    Ok(SetupReport {
        contact_email: config.contact_email.clone(),
        contact_whatsapp: config.contact_whatsapp.clone(),
        smtp_configured,
    })
}

fn prompt_smtp_custom(default_username: &str) -> Result<(String, u16, String)> {
    let host: String = Input::new()
        .with_prompt("SMTP server host (e.g. smtp.gmail.com)")
        .interact_text()?;
    let port_text: String = Input::new()
        .with_prompt("SMTP port")
        .default("587".to_string())
        .interact_text()?;
    let port: u16 = port_text
        .trim()
        .parse()
        .context("port must be a number like 587")?;
    let username: String = Input::new()
        .with_prompt("SMTP username")
        .default(default_username.to_string())
        .interact_text()?;
    Ok((host.trim().to_string(), port, username.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Role;

    fn test_config() -> Config {
        Config::new("demo", Role::Contributor)
    }

    #[test]
    fn mailto_is_encoded() {
        let url = build_mailto("dev@example.com", "Hi there", "Line one\nLine two & more");
        assert!(url.starts_with("mailto:dev@example.com?subject=Hi%20there"));
        assert!(url.contains("body=Line%20one%0ALine%20two%20%26%20more"));
    }

    #[test]
    fn whatsapp_url_is_built() -> Result<()> {
        let phone = normalize_phone("+91 98765-43210")?;
        assert_eq!(phone, "919876543210");
        let url = build_whatsapp_url(&phone, "Hello dev");
        assert_eq!(url, "https://wa.me/919876543210?text=Hello%20dev");
        Ok(())
    }

    #[test]
    fn recipient_resolution_prefers_saved_contacts() -> Result<()> {
        let mut config = test_config();
        config.contact_email = Some("dev@example.com".into());
        config.contact_whatsapp = Some("919876543210".into());
        assert_eq!(
            resolve_recipient(SendChannel::Email, &config, None)?,
            "dev@example.com"
        );
        assert_eq!(
            resolve_recipient(SendChannel::WhatsApp, &config, None)?,
            "919876543210"
        );
        assert_eq!(
            resolve_recipient(SendChannel::Email, &config, Some("other@example.org"))?,
            "other@example.org"
        );
        assert!(resolve_recipient(SendChannel::Email, &test_config(), None).is_err());
        Ok(())
    }

    #[test]
    fn validation_rejects_junk() {
        assert!(validate_email("not-an-email").is_err());
        assert!(validate_email("a@b.co").is_ok());
        assert!(normalize_phone("123").is_err());
        assert!(normalize_phone("+91 98765 43210").is_ok());
    }
}
