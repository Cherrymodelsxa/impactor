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

/// Apple limits how fast login requests may come and answers 503 beyond that. `crate::client` opens
/// a connection per request, so waiting a little and trying again gets through. The total has to stay
/// under 30 s: the anisette data sent along is used for at most 90 s and may be 60 s old already.
const MAX_RETRIES_503: u32 = 7;
const RETRY_DELAY_503: std::time::Duration = std::time::Duration::from_secs(3);

/// Send a login request, trying again when Apple answers 503.
pub async fn send_retrying(req: RequestBuilder) -> Result<Response, reqwest::Error> {
    send_retrying_with(req, RETRY_DELAY_503).await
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
        tokio::time::sleep(delay).await;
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
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Stand-in for Apple: the first `failures` connections only get 503, and on any connection
    /// the second request onwards gets 503 too. Connections are kept open.
    fn server(failures: u32) -> (String, Arc<AtomicU32>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicU32::new(0));
        let counter = requests.clone();
        std::thread::spawn(move || {
            for (connection, stream) in listener.incoming().enumerate() {
                let mut stream = stream.unwrap();
                let counter = counter.clone();
                std::thread::spawn(move || {
                    let mut on_this_connection = 0;
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                        // The body must be sent again in full on every try.
                        if !request.ends_with(b"login-body") {
                            continue;
                        }
                        request.clear();
                        counter.fetch_add(1, Ordering::SeqCst);
                        let ok = connection as u32 >= failures && on_this_connection == 0;
                        on_this_connection += 1;
                        let status = if ok { "200 OK" } else { "503 Service Temporarily Unavailable" };
                        write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
                    }
                });
            }
        });
        (url, requests)
    }

    /// Send `count` login requests in a row with the app's own client.
    fn run(failures: u32, count: u32) -> (Vec<u16>, u32) {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let (url, requests) = server(failures);
        let statuses = tokio::runtime::Runtime::new().unwrap().block_on(async {
            let client = crate::client().unwrap();
            let mut statuses = Vec::new();
            for _ in 0..count {
                let req = client.post(&url).body("login-body");
                let res = send_retrying_with(req, std::time::Duration::from_millis(1)).await;
                statuses.push(res.unwrap().status().as_u16());
            }
            statuses
        });
        (statuses, requests.load(Ordering::SeqCst))
    }

    #[test]
    fn every_request_gets_its_own_connection() {
        assert_eq!(run(0, 5), (vec![200; 5], 5));
    }

    #[test]
    fn retries_after_503() {
        assert_eq!(run(3, 1), (vec![200], 4));
    }

    #[test]
    fn gives_up_after_the_limit() {
        assert_eq!(run(u32::MAX, 1), (vec![503], MAX_RETRIES_503 + 1));
    }
}
