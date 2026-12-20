mod login;
mod token;
mod two_factor_auth;

use aes::cipher::BlockModeDecrypt;
use cbc::cipher::{KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{RequestBuilder, Response, StatusCode};
use sha2::Sha256;
use srp::ClientVerifier;

use crate::Error;

/// Apple's login servers answer 503 to a share of perfectly valid requests (about 1 in 8 on
/// 20 Dec 2026), before looking at them, and one sign-in needs several requests in a row.
const MAX_RETRIES_503: u32 = 6;

/// Send a login request, trying again when Apple answers 503.
pub async fn send_retrying(req: RequestBuilder) -> Result<Response, reqwest::Error> {
    send_retrying_with(req, std::time::Duration::from_secs(1)).await
}

async fn send_retrying_with(
    req: RequestBuilder,
    delay: std::time::Duration,
) -> Result<Response, reqwest::Error> {
    for attempt in 1..=MAX_RETRIES_503 {
        let Some(this_try) = req.try_clone() else {
            break;
        };
        let res = this_try.send().await?;
        if res.status() != StatusCode::SERVICE_UNAVAILABLE {
            return Ok(res);
        }
        log::warn!("Apple answered 503, retry {attempt}/{MAX_RETRIES_503}");
        tokio::time::sleep(delay * attempt.min(3)).await;
    }
    req.send().await
}

pub async fn parse_response(
    step: &'static str,
    res: Result<Response, reqwest::Error>,
) -> Result<plist::Dictionary, Error> {
    let res = res?;
    let status = res.status();
    
    if !status.is_success() {
        return Err(Error::GeneralHttpError {
            url: res.url().to_string(),
            status: status.as_u16(),
            step,
            // body: res.text().await?,
        })
    }
    
    let text = res.text().await?;
    let res: plist::Dictionary = plist::from_bytes(text.as_bytes())?;
    let res: plist::Value = res.get("Response").unwrap().to_owned();
    match res {
        plist::Value::Dictionary(dict) => Ok(dict),
        _ => Err(crate::Error::Parse),
    }
}

pub fn check_error(res: &plist::Dictionary) -> Result<(), Error> {
    let res = match res.get("Status") {
        Some(plist::Value::Dictionary(d)) => d,
        _ => &res,
    };

    if res.get("ec").unwrap().as_signed_integer().unwrap() != 0 {
        return Err(Error::AuthSrpWithMessage(
            res.get("ec").unwrap().as_signed_integer().unwrap().into(),
            res.get("em").unwrap().as_string().unwrap().to_owned(),
        ));
    }

    Ok(())
}

pub fn decrypt_cbc(usr: &ClientVerifier<Sha256>, data: &[u8]) -> Vec<u8> {
    let extra_data_key = create_session_key(usr, "extra data key:");
    let extra_data_iv = create_session_key(usr, "extra data iv:");
    let extra_data_iv = &extra_data_iv[..16];

    cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
        .unwrap()
        .decrypt_padded_vec::<Pkcs7>(&data)
        .unwrap()
}

pub fn create_session_key(usr: &ClientVerifier<Sha256>, name: &str) -> Vec<u8> {
    Hmac::<Sha256>::new_from_slice(&usr.key())
        .unwrap()
        .chain_update(name.as_bytes())
        .finalize()
        .into_bytes()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Local server answering 503 `failures` times, then 200. Returns the final status and the hit count.
    fn run(failures: u32) -> (u16, u32) {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicU32::new(0));
        let server_hits = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                // The body must be sent again in full on every try.
                while !request.ends_with(b"login-body") {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0, "request without its body");
                    request.extend_from_slice(&buf[..n]);
                }
                let hit = server_hits.fetch_add(1, Ordering::SeqCst);
                let status = if hit < failures {
                    "503 Service Temporarily Unavailable"
                } else {
                    "200 OK"
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        let status = tokio::runtime::Runtime::new().unwrap().block_on(async {
            let req = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .post(url)
                .body("login-body");
            send_retrying_with(req, std::time::Duration::from_millis(1))
                .await
                .unwrap()
                .status()
        });
        (status.as_u16(), hits.load(Ordering::SeqCst))
    }

    #[test]
    fn no_retry_when_apple_answers() {
        assert_eq!(run(0), (200, 1));
    }

    #[test]
    fn retries_after_503() {
        assert_eq!(run(3), (200, 4));
    }

    #[test]
    fn gives_up_after_the_limit() {
        assert_eq!(run(u32::MAX), (503, MAX_RETRIES_503 + 1));
    }
}
