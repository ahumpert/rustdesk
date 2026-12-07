//! remotecontrol hardening.
//!
//! 1. Built-in configuration: own rendezvous server and key, click-to-approve
//!    only, no password access, no remote config changes. Applied as
//!    OVERWRITE_SETTINGS so the user cannot change it in the UI.
//! 2. Controller allowlist: the controlled side sends a random nonce in the
//!    `Hash` message. The controller signs it with its Ed25519 key (RustDesk's
//!    own device key pair, `Config::get_key_pair()`) and sends the public key
//!    and signature in `LoginRequest.controller_auth`. The controlled side
//!    accepts the login only if the key is in the compiled-in allowlist and
//!    the signature is valid, and it checks this *before* the accept dialog
//!    is shown.
//!
//! Build-time configuration (environment variables when running cargo):
//! - `RC_RENDEZVOUS_SERVER`   host[:port] of your hbbs, e.g. `rd.example.com`
//! - `RC_SERVER_KEY`          content of hbbs' `id_ed25519.pub`
//! - `RC_ALLOWED_CONTROLLERS` `name=BASE64PK,name2=BASE64PK` (public keys as
//!                            printed by `<app> --controller-pubkey`)
//!
//! Without `RC_ALLOWED_CONTROLLERS` every incoming connection is rejected
//! (fail closed).
#![allow(deprecated)] // base64::encode/decode, same as src/common.rs

use base::message_proto::{ControllerAuth, LoginRequest};
use hbb_common::{
    base64,
    config::{self, Config},
    log,
    sodiumoxide::{crypto::sign, randombytes},
};

pub const NONCE_LEN: usize = 32;
const SIGN_CONTEXT: &[u8] = b"remotecontrol-controller-auth-v1\0";

const RENDEZVOUS_SERVER: Option<&str> = option_env!("RC_RENDEZVOUS_SERVER");
const SERVER_KEY: Option<&str> = option_env!("RC_SERVER_KEY");
const ALLOWED_CONTROLLERS: Option<&str> = option_env!("RC_ALLOWED_CONTROLLERS");

/// Settings forced on every build of this fork, whatever the user configured.
const FORCED_SETTINGS: &[(&str, &str)] = &[
    // Every incoming session needs a click by the local user.
    ("approve-mode", "click"),
    // Passwords cannot bypass the dialog (also not on the logon screen).
    ("verification-method", "use-temporary-password"),
    ("allow-logon-screen-password", "N"),
    // The controller must not change settings on this machine.
    ("allow-remote-config-modification", "N"),
    // Only connections via our own rendezvous server, no direct IP access.
    ("direct-server", "N"),
    ("enable-lan-discovery", "N"),
];

const FORCED_BUILTIN_SETTINGS: &[(&str, &str)] = &[
    ("hide-security-settings", "Y"),
    ("hide-network-settings", "Y"),
    ("hide-server-settings", "Y"),
    ("hide-proxy-settings", "Y"),
    ("allow-logon-screen-password", "N"),
];

/// Hard options (read via `is_some_hard_opton`, never from the user's config).
const FORCED_HARD_SETTINGS: &[(&str, &str)] = &[
    // Portable only: no "Install" card, `--install`/`--silent-install`/`--update`
    // are ignored. An installed copy would run as a second instance with the
    // same ID and key next to the portable one.
    ("disable-installation", "Y"),
];

/// Apply the compiled-in configuration. Called after `load_custom_client()`
/// so it wins over a `custom.txt` too.
pub fn apply_builtin_config() {
    let mut overwrite = config::OVERWRITE_SETTINGS.write().unwrap();
    if let Some(server) = RENDEZVOUS_SERVER.filter(|s| !s.is_empty()) {
        overwrite.insert("custom-rendezvous-server".to_owned(), server.to_owned());
    }
    if let Some(key) = SERVER_KEY.filter(|s| !s.is_empty()) {
        overwrite.insert("key".to_owned(), key.to_owned());
    }
    for (k, v) in FORCED_SETTINGS {
        overwrite.insert((*k).to_owned(), (*v).to_owned());
    }
    drop(overwrite);
    let mut builtin = config::BUILTIN_SETTINGS.write().unwrap();
    for (k, v) in FORCED_BUILTIN_SETTINGS {
        builtin.insert((*k).to_owned(), (*v).to_owned());
    }
    drop(builtin);
    let mut hard = config::HARD_SETTINGS.write().unwrap();
    for (k, v) in FORCED_HARD_SETTINGS {
        hard.insert((*k).to_owned(), (*v).to_owned());
    }
}

/// Fresh random nonce for the `Hash` message of an incoming connection.
pub fn new_nonce() -> Vec<u8> {
    randombytes::randombytes(NONCE_LEN)
}

/// The exact bytes the controller signs. Length-prefixed so fields cannot be
/// shifted into each other.
fn signed_payload(nonce: &[u8], target_id: &str, controller_id: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(SIGN_CONTEXT.len() + nonce.len() + 64);
    v.extend_from_slice(SIGN_CONTEXT);
    for part in [nonce, target_id.as_bytes(), controller_id.as_bytes()] {
        v.extend_from_slice(&(part.len() as u32).to_be_bytes());
        v.extend_from_slice(part);
    }
    v
}

/// Public key as it is stored in the config file, if any.
fn stored_public_key() -> Option<Vec<u8>> {
    #[derive(serde_derive::Deserialize)]
    struct OnlyKeyPair {
        #[serde(default)]
        key_pair: (Vec<u8>, Vec<u8>),
    }
    let text = std::fs::read_to_string(Config::file()).ok()?;
    let c: OnlyKeyPair = hbb_common::toml::from_str(&text).ok()?;
    (!c.key_pair.1.is_empty()).then_some(c.key_pair.1)
}

/// This device's controller public key (base64), for registering it.
///
/// `Config::get_key_pair()` stores a newly generated pair in a background
/// thread. A short-lived CLI process would exit before that thread writes it,
/// and every call would print a different, never-saved key. So wait until the
/// key is on disk and only then return it.
pub fn my_public_key() -> Result<String, String> {
    let pk = Config::get_key_pair().1;
    for _ in 0..100 {
        if stored_public_key().as_deref() == Some(&pk[..]) {
            return Ok(base64::encode(&pk));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!(
        "key was not saved to {} (no write permission?)",
        Config::file().display()
    ))
}

/// Controller side: sign the nonce from the peer's `Hash` into the login
/// request. Does nothing if the peer sent no nonce (an unmodified RustDesk).
pub fn sign_login(lr: &mut LoginRequest, nonce: &[u8]) {
    if nonce.is_empty() {
        return;
    }
    let (sk, pk) = Config::get_key_pair();
    let Some(sk) = sign::SecretKey::from_slice(&sk) else {
        log::error!("controller_auth: invalid local secret key");
        return;
    };
    let sig = sign::sign_detached(&signed_payload(nonce, &lr.username, &lr.my_id), &sk);
    lr.controller_auth = Some(ControllerAuth {
        pk: pk.into(),
        signature: sig.to_bytes().to_vec().into(),
        ..Default::default()
    })
    .into();
}

#[derive(Debug, Clone)]
struct AllowedController {
    name: String,
    pk: sign::PublicKey,
}

fn parse_allowlist(raw: &str) -> Vec<AllowedController> {
    raw.split(|c| c == ',' || c == '\n' || c == ';')
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .filter_map(|entry| {
            let (name, key) = match entry.split_once('=') {
                // base64 may end in '=', so split on the first '=' only when
                // the part before it is not itself part of the key.
                Some((n, k)) if !k.is_empty() && n.len() < 44 => (n.trim(), k.trim()),
                _ => ("", entry),
            };
            let bytes = base64::decode(key).ok()?;
            let pk = sign::PublicKey::from_slice(&bytes)?;
            let name = if name.is_empty() {
                fingerprint(&bytes)
            } else {
                name.to_owned()
            };
            Some(AllowedController { name, pk })
        })
        .collect()
}

hbb_common::lazy_static::lazy_static! {
    static ref ALLOWLIST: Vec<AllowedController> = {
        let list = parse_allowlist(ALLOWED_CONTROLLERS.unwrap_or_default());
        if list.is_empty() {
            log::warn!("controller_auth: no controllers registered, all incoming connections will be rejected");
        }
        list
    };
}

/// Short human-readable fingerprint of a public key.
pub fn fingerprint(pk: &[u8]) -> String {
    use hbb_common::sha2::{Digest, Sha256};
    let h = Sha256::digest(pk);
    h[..6]
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Controlled side: check the controller's proof. Returns the registered
/// controller's name on success.
pub fn verify_login(lr: &LoginRequest, nonce: &[u8]) -> Result<String, &'static str> {
    verify_with(&ALLOWLIST, lr, nonce)
}

fn verify_with(
    allowlist: &[AllowedController],
    lr: &LoginRequest,
    nonce: &[u8],
) -> Result<String, &'static str> {
    if nonce.len() != NONCE_LEN {
        return Err("internal error: missing nonce");
    }
    let Some(auth) = lr.controller_auth.as_ref() else {
        return Err("Controller not registered");
    };
    let Some(pk) = sign::PublicKey::from_slice(&auth.pk) else {
        return Err("Controller not registered");
    };
    let Some(entry) = allowlist.iter().find(|c| c.pk == pk) else {
        log::warn!(
            "controller_auth: unknown controller key {} from id {}",
            fingerprint(&auth.pk),
            lr.my_id
        );
        return Err("Controller not registered");
    };
    let Ok(sig) = sign::Signature::from_bytes(&auth.signature) else {
        return Err("Controller signature invalid");
    };
    if !sign::verify_detached(&sig, &signed_payload(nonce, &lr.username, &lr.my_id), &pk) {
        log::warn!("controller_auth: bad signature for controller {}", entry.name);
        return Err("Controller signature invalid");
    }
    log::info!("controller_auth: verified controller {}", entry.name);
    Ok(entry.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (sign::PublicKey, sign::SecretKey) {
        hbb_common::sodiumoxide::init().ok();
        sign::gen_keypair()
    }

    fn signed_lr(sk: &sign::SecretKey, pk: &sign::PublicKey, nonce: &[u8]) -> LoginRequest {
        let mut lr = LoginRequest {
            username: "123456789".into(),
            my_id: "987654321".into(),
            ..Default::default()
        };
        let sig = sign::sign_detached(&signed_payload(nonce, &lr.username, &lr.my_id), sk);
        lr.controller_auth = Some(ControllerAuth {
            pk: pk.0.to_vec().into(),
            signature: sig.to_bytes().to_vec().into(),
            ..Default::default()
        })
        .into();
        lr
    }

    fn allow(name: &str, pk: &sign::PublicKey) -> Vec<AllowedController> {
        parse_allowlist(&format!("{}={}", name, base64::encode(pk.0)))
    }

    #[test]
    fn accepts_registered_controller() {
        let (pk, sk) = keypair();
        let nonce = new_nonce();
        let lr = signed_lr(&sk, &pk, &nonce);
        assert_eq!(verify_with(&allow("mac", &pk), &lr, &nonce).unwrap(), "mac");
    }

    #[test]
    fn rejects_unknown_key() {
        let (pk, sk) = keypair();
        let (other, _) = keypair();
        let nonce = new_nonce();
        let lr = signed_lr(&sk, &pk, &nonce);
        assert!(verify_with(&allow("mac", &other), &lr, &nonce).is_err());
    }

    #[test]
    fn rejects_missing_auth() {
        let (pk, _) = keypair();
        let nonce = new_nonce();
        let lr = LoginRequest::default();
        assert!(verify_with(&allow("mac", &pk), &lr, &nonce).is_err());
    }

    #[test]
    fn rejects_replay_with_other_nonce() {
        let (pk, sk) = keypair();
        let lr = signed_lr(&sk, &pk, &new_nonce());
        assert!(verify_with(&allow("mac", &pk), &lr, &new_nonce()).is_err());
    }

    #[test]
    fn rejects_tampered_ids() {
        let (pk, sk) = keypair();
        let nonce = new_nonce();
        let mut lr = signed_lr(&sk, &pk, &nonce);
        lr.my_id = "111111111".into();
        assert!(verify_with(&allow("mac", &pk), &lr, &nonce).is_err());
    }

    #[test]
    fn rejects_when_allowlist_empty() {
        let (pk, sk) = keypair();
        let nonce = new_nonce();
        let lr = signed_lr(&sk, &pk, &nonce);
        assert!(verify_with(&[], &lr, &nonce).is_err());
    }

    #[test]
    fn parses_allowlist_formats() {
        let (pk1, _) = keypair();
        let (pk2, _) = keypair();
        let raw = format!(
            "# comment\narndt-mac={}\n{}",
            base64::encode(pk1.0),
            base64::encode(pk2.0)
        );
        let list = parse_allowlist(&raw);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "arndt-mac");
        assert_eq!(list[1].name, fingerprint(&pk2.0));
        assert!(parse_allowlist("garbage,x=notbase64").is_empty());
    }

    #[test]
    fn builtin_config_disables_installation() {
        apply_builtin_config();
        assert!(config::is_disable_installation());
        assert_eq!(config::Config::get_option("approve-mode"), "click");
    }
}
