use omnisette::AnisetteConfiguration;
use plist::{Dictionary, Value};
use reqwest::header::{HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use srp::groups::G2048;

use crate::Error;

use crate::auth::account::{check_error, parse_response, send_retrying};
use crate::auth::anisette_data::AnisetteData;
use crate::auth::{
    Account, ChallengeRequest, ChallengeRequestBody, GSA_ENDPOINT, InitRequest, InitRequestBody,
    LoginState, RequestHeader, TrustedPhoneNumber, TwoFactorAction, TwoFactorMethod,
    TwoFactorRequest,
};

#[macro_export]
macro_rules! plist_get_string {
    ($base:expr, $( $path:literal )+, $final_key:literal) => {{
        let mut current_val = $base;
        $(
            current_val = current_val
                .get($path)
                .expect(concat!("Missing dictionary key: ", $path))
                .as_dictionary()
                .expect(concat!("Key value is not a dictionary: ", $path));
        )+
        current_val
            .get($final_key)
            .expect(concat!("Missing string key: ", $final_key))
            .as_string()
            .expect(concat!("Value is not a string: ", $final_key))
            .to_string()
    }};

    ($base:expr, $key:literal) => {{
        $base
            .get($key)
            .expect(concat!("Missing key: ", $key))
            .as_string()
            .expect(concat!("Value is not a string: ", $key))
            .to_string()
    }};
}

/// Since 25 Dec 2026 Apple answers `init` with -20970 ("Your account information was entered
/// incorrectly") when the sign-in names no app, before it looks at the account or the password. Any
/// name will do (SideInstaller's measurements); Xcode is the app whose token is asked for afterwards.
const CLIENT_APP_NAME: &str = "Xcode";

/// Since about 20 Dec 2026 Apple refuses most new anisette identities at `init` with -29004 ("This
/// action could not be completed due to possible environment mismatch"), about eleven in twelve on
/// 25 Dec. The answer belongs to the identity: a new one is provisioned and the sign-in starts again.
/// Refused tries don't count towards the account's lock (SideInstaller, 14 of 14).
const IDENTITY_REFUSED: i64 = -29004;
const MAX_IDENTITIES: u32 = 30;

/// The `cpd` of the two sign-in requests (`init`, `complete`): the anisette data, naming the app.
fn login_cpd(anisette: &AnisetteData) -> Dictionary {
    let mut cpd = anisette.to_plist(true, false, false);
    cpd.insert("capp".to_string(), Value::String(CLIENT_APP_NAME.to_string()));
    cpd
}

fn identity_refused(err: &Error) -> bool {
    matches!(err, Error::AuthSrpWithMessage(code, _) if *code == IDENTITY_REFUSED)
}

/// Run `attempt` again with a new anisette identity each time Apple refuses one (`forget` drops it,
/// never kept), up to `max` identities. Any other answer, success or error, ends it at once.
async fn with_new_identities<T, A, Fut, F>(max: u32, mut attempt: A, mut forget: F) -> Result<T, Error>
where
    A: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<T, Error>>,
    F: FnMut() -> Result<(), Error>,
{
    let mut n = 1;
    loop {
        match attempt(n).await {
            Err(err) if identity_refused(&err) => {
                forget()?;
                if n >= max {
                    return Err(err);
                }
                log::warn!("Apple refused anisette identity {n}/{max} (-29004), provisioning a new one");
                n += 1;
            }
            other => return other,
        }
    }
}

impl Account {
    pub async fn login(
        appleid_closure: impl Fn() -> Result<(String, String), String>,
        tfa_closure: impl Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
        config: AnisetteConfiguration,
    ) -> Result<Account, Error> {
        let appleid_closure = &appleid_closure;
        let tfa_closure = &tfa_closure;
        with_new_identities(
            MAX_IDENTITIES,
            |_| {
                let config = config.clone();
                async move {
                    let anisette = AnisetteData::new(config).await?;
                    Account::login_with_anisette(appleid_closure, tfa_closure, anisette).await
                }
            },
            || {
                omnisette::forget_provisioning(&config)?;
                Ok(())
            },
        )
        .await
    }

    pub async fn login_with_anisette<
        F: Fn() -> Result<(String, String), String>,
        G: Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
    >(
        appleid_closure: F,
        tfa_closure: G,
        anisette: AnisetteData,
    ) -> Result<Account, Error> {
        let mut _self = Account::new_with_anisette(anisette)?;
        let (username, password) = appleid_closure().map_err(|e| {
            Error::AuthSrpWithMessage(0, format!("Failed to get Apple ID credentials: {}", e))
        })?;

        let mut response = _self.login_email_pass(&username, &password).await?;
        // Cached so the caller can be offered an SMS fallback even when a trusted
        // device handled the push. Fetched lazily the first time 2FA is needed.
        let mut trusted_phone_numbers: Vec<TrustedPhoneNumber> = Vec::new();

        loop {
            match response {
                LoginState::NeedsDevice2FA => {
                    response = _self.send_2fa_to_devices().await?;
                    if trusted_phone_numbers.is_empty() {
                        if let Ok(extras) = _self.get_auth_extras().await {
                            trusted_phone_numbers = extras.trusted_phone_numbers;
                        }
                    }
                }
                LoginState::Needs2FAVerification => {
                    if trusted_phone_numbers.is_empty() {
                        if let Ok(extras) = _self.get_auth_extras().await {
                            trusted_phone_numbers = extras.trusted_phone_numbers;
                        }
                    }
                    let request = TwoFactorRequest {
                        method: TwoFactorMethod::Device,
                        trusted_phone_numbers: trusted_phone_numbers.clone(),
                    };
                    match tfa_closure(request).map_err(|e| {
                        Error::AuthSrpWithMessage(0, format!("Failed to get 2FA code: {}", e))
                    })? {
                        TwoFactorAction::SubmitCode(code) => {
                            response = _self.verify_2fa(code).await?
                        }
                        TwoFactorAction::SendSms(id) => {
                            response = _self.send_sms_2fa_to_devices(id).await?
                        }
                    }
                }
                LoginState::NeedsSMS2FA => {
                    if trusted_phone_numbers.is_empty() {
                        if let Ok(extras) = _self.get_auth_extras().await {
                            trusted_phone_numbers = extras.trusted_phone_numbers;
                        }
                    }
                    let id = trusted_phone_numbers.first().map(|p| p.id).unwrap_or(1);
                    response = _self.send_sms_2fa_to_devices(id).await?;
                }
                LoginState::NeedsSMS2FAVerification(body) => {
                    let request = TwoFactorRequest {
                        method: TwoFactorMethod::Sms,
                        trusted_phone_numbers: trusted_phone_numbers.clone(),
                    };
                    match tfa_closure(request).map_err(|e| {
                        Error::AuthSrpWithMessage(0, format!("Failed to get SMS 2FA code: {}", e))
                    })? {
                        TwoFactorAction::SubmitCode(code) => {
                            response = _self.verify_sms_2fa(code, body).await?
                        }
                        TwoFactorAction::SendSms(id) => {
                            response = _self.send_sms_2fa_to_devices(id).await?
                        }
                    }
                }
                LoginState::NeedsLogin => {
                    response = _self.login_email_pass(&username, &password).await?
                }
                LoginState::LoggedIn => return Ok(_self),
                LoginState::NeedsExtraStep(step) => {
                    if _self.get_pet().is_some() {
                        return Ok(_self);
                    } else {
                        return Err(Error::ExtraStep(step));
                    }
                }
            }
        }
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<LoginState, Error> {
        let username_for_spd = username.to_string().to_lowercase();
        let srp_client = srp::Client::<G2048, Sha256>::new_with_options(false);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        let anisette = self.get_anisette().await;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );
        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.insert(
            "User-Agent",
            HeaderValue::from_str(&anisette.user_agent).unwrap(),
        );
        gsa_headers.insert(
            "X-MMe-Client-Info",
            HeaderValue::from_str(&anisette.get_header("x-mme-client-info")?).unwrap(),
        );

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let init_body = InitRequestBody {
            a_pub: plist::Value::Data(a_pub),
            cpd: login_cpd(&anisette),
            operation: "init".to_string(),
            ps: vec!["s2k".to_string(), "s2k_fo".to_string()],
            username: username_for_spd.clone(),
        };

        let init_packet = InitRequest {
            header: header.clone(),
            request: init_body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &init_packet)?;

        let res = send_retrying(
            self.client
                .post(GSA_ENDPOINT)
                .headers(gsa_headers.clone())
                .body(buffer)
        )
        .await;

        let res = parse_response("sign-in step 1", res).await?;
        check_error(&res)?;

        let salt = res.get("s").unwrap().as_data().unwrap();
        let b_pub = res.get("B").unwrap().as_data().unwrap();
        let iters = res.get("i").unwrap().as_signed_integer().unwrap();
        let c = res.get("c").unwrap().as_string().unwrap();

        let hashed_password = Sha256::digest(password.as_bytes());

        let mut password_buf = [0u8; 32];
        pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(
            &hashed_password,
            salt,
            iters as u32,
            &mut password_buf,
        )?;

        let verifier = srp_client
            .process_reply(&a, username_for_spd.as_bytes(), &password_buf, salt, b_pub)
            .unwrap();

        let challenge_body = ChallengeRequestBody {
            m: plist::Value::Data(verifier.proof().to_vec()),
            c: c.to_string(),
            cpd: login_cpd(&anisette),
            operation: "complete".to_string(),
            username: username_for_spd.clone(),
        };

        let challenge_packet = ChallengeRequest {
            header,
            request: challenge_body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &challenge_packet)?;

        gsa_headers.insert("Connection", HeaderValue::from_static("close"));

        let res = send_retrying(
            self.client
                .post(GSA_ENDPOINT)
                .headers(gsa_headers)
                .body(buffer)
        )
        .await;

        let res = parse_response("sign-in step 2", res).await?;
        check_error(&res)?;

        let m2 = res.get("M2").unwrap().as_data().unwrap();
        verifier.verify_server(m2).unwrap();

        let spd_encrypted = res.get("spd").unwrap().as_data().unwrap();
        let spd_decrypted = super::decrypt_cbc(&verifier, spd_encrypted);
        let mut spd: Dictionary = plist::from_bytes(&spd_decrypted).unwrap();

        if !spd.contains_key("appleId") {
            spd.insert(
                "appleId".to_string(),
                plist::Value::String(username_for_spd),
            );
        }

        self.spd = Some(spd);

        let status = res.get("Status").unwrap().as_dictionary().unwrap();
        if let Some(Value::String(auth_type)) = status.get("au") {
            return match auth_type.as_str() {
                "trustedDeviceSecondaryAuth" => Ok(LoginState::NeedsDevice2FA),
                "secondaryAuth" => Ok(LoginState::NeedsSMS2FA),
                other => Ok(LoginState::NeedsExtraStep(other.to_string())),
            };
        }

        if status.get("hsc").and_then(|v| v.as_signed_integer()) == Some(409) {
            return Ok(LoginState::Needs2FAVerification);
        }

        Ok(LoginState::LoggedIn)
    }

    pub fn get_pet(&self) -> Option<String> {
        let base = self.spd.as_ref().unwrap();
        let token = base.get("t")?.as_dictionary()?;

        Some(plist_get_string!(token, "com.apple.gs.idms.pet", "token"))
    }

    pub fn get_name(&self) -> (String, String) {
        let base = self.spd.as_ref().unwrap();
        (plist_get_string!(base, "fn"), plist_get_string!(base, "ln"))
    }

    pub async fn get_anisette(&self) -> AnisetteData {
        let mut locked = self.anisette.lock().await;
        if locked.needs_refresh() {
            *locked = locked.refresh().await.unwrap();
        }
        locked.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::time::SystemTime;

    fn refused() -> Error {
        Error::AuthSrpWithMessage(
            IDENTITY_REFUSED,
            "This action could not be completed due to possible environment mismatch.".to_string(),
        )
    }

    fn run<T>(fut: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Runtime::new().unwrap().block_on(fut)
    }

    #[test]
    fn a_refused_identity_gives_way_to_a_new_one() {
        let forgotten = Cell::new(0);
        let out = run(with_new_identities(
            MAX_IDENTITIES,
            |n| async move { if n < 4 { Err(refused()) } else { Ok(n) } },
            || {
                forgotten.set(forgotten.get() + 1);
                Ok(())
            },
        ));
        assert_eq!(out.unwrap(), 4);
        assert_eq!(forgotten.get(), 3);
    }

    #[test]
    fn gives_up_after_the_last_identity_and_keeps_none() {
        let (tries, forgotten) = (Cell::new(0), Cell::new(0));
        let out: Result<(), Error> = run(with_new_identities(
            5,
            |n| {
                tries.set(n);
                async { Err(refused()) }
            },
            || {
                forgotten.set(forgotten.get() + 1);
                Ok(())
            },
        ));
        assert!(identity_refused(&out.unwrap_err()));
        assert_eq!((tries.get(), forgotten.get()), (5, 5));
    }

    #[test]
    fn another_answer_ends_at_once() {
        let forgotten = Cell::new(0);
        let out: Result<(), Error> = run(with_new_identities(
            MAX_IDENTITIES,
            |_| async {
                Err(Error::AuthSrpWithMessage(-22406, "Your Apple Account or password was incorrect.".into()))
            },
            || {
                forgotten.set(forgotten.get() + 1);
                Ok(())
            },
        ));
        assert!(matches!(out, Err(Error::AuthSrpWithMessage(-22406, _))));
        assert_eq!(forgotten.get(), 0, "an accepted identity is kept");
    }

    #[test]
    fn the_sign_in_names_its_app() {
        let anisette = AnisetteData {
            base_headers: HashMap::from([
                ("X-Apple-I-MD".to_string(), "otp".to_string()),
                ("X-Mme-Client-Info".to_string(), "<Mac> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".to_string()),
            ]),
            user_agent: "ua".to_string(),
            generated_at: SystemTime::now(),
            config: AnisetteConfiguration::default(),
        };
        let cpd = login_cpd(&anisette);
        assert_eq!(cpd.get("capp").and_then(|v| v.as_string()), Some("Xcode"));
        assert_eq!(cpd.get("X-Apple-I-MD").and_then(|v| v.as_string()), Some("otp"));
        assert_eq!(cpd.get("bootstrap").and_then(|v| v.as_string()), Some("true"));
        assert!(!anisette.to_plist(true, false, false).contains_key("capp"), "only the sign-in names it");
    }

    // Identité présentée à Apple (omnisette, remote v3) : testée ici, omnisette ne se compile pas seul en test.
    use omnisette::remote_anisette_v3::{is_refused_mac, state_file_name, use_legacy_state};
    use omnisette::{CURRENT_MAC_CLIENT_INFO, LEGACY_MAC_CLIENT_INFO, forget_provisioning};
    use std::fs;
    use std::path::PathBuf;

    fn dir(name: &str, files: &[&str]) -> PathBuf {
        let d = std::env::temp_dir().join(format!("orq-identity-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for f in files {
            fs::write(d.join(state_file_name(f)), b"x").unwrap();
        }
        d
    }

    #[test]
    fn identity_refused_macs() {
        assert!(is_refused_mac("<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"));
        assert!(is_refused_mac("<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"));
        assert!(!is_refused_mac(CURRENT_MAC_CLIENT_INFO));
        assert!(!is_refused_mac(LEGACY_MAC_CLIENT_INFO));
    }

    #[test]
    fn identity_current_mac_is_not_iloaders() {
        assert!(CURRENT_MAC_CLIENT_INFO.contains("<Mac OS X;26.6;25F84>"));
        assert_ne!(state_file_name(CURRENT_MAC_CLIENT_INFO), state_file_name(LEGACY_MAC_CLIENT_INFO));
    }

    #[test]
    fn identity_legacy_state_kept_for_a_saved_session_only() {
        let legacy = dir("legacy", &[LEGACY_MAC_CLIENT_INFO]);
        assert!(use_legacy_state(true, false, &legacy));
        assert!(!use_legacy_state(true, true, &legacy), "new sign-in: never the legacy Mac");
        assert!(!use_legacy_state(false, false, &legacy), "the server's own Mac is kept");
        let both = dir("both", &[LEGACY_MAC_CLIENT_INFO, CURRENT_MAC_CLIENT_INFO]);
        assert!(!use_legacy_state(true, false, &both), "the current Mac has signed in since");
        assert!(!use_legacy_state(true, false, &dir("none", &[])));
    }

    #[test]
    fn identity_forget_provisioning_removes_states_only() {
        let d = dir("forget", &[LEGACY_MAC_CLIENT_INFO, CURRENT_MAC_CLIENT_INFO]);
        fs::write(d.join("accounts.json"), b"{}").unwrap();
        let config = AnisetteConfiguration::default().set_configuration_path(d.clone());
        assert_eq!(forget_provisioning(&config).unwrap(), 2);
        assert!(d.join("accounts.json").exists());
        assert_eq!(forget_provisioning(&config).unwrap(), 0);
    }
}
