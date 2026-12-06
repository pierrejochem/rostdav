//! Refused registrations leave one log line each, without secrets. A test binary of its own: the
//! capturing subscriber logs everything at trace level, which would slow the timed tests in
//! `flow.rs`.

use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use rostdav_app::testkit::{self, Opts};
use rostdav_core::ClientIp;
use serde_json::json;
use tower::ServiceExt;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

async fn status_of(app: &Router, body: impl Into<Body>) -> StatusCode {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/devices/register")
        .extension(ClientIp(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))))
        .body(body.into())
        .expect("req");
    app.clone().oneshot(req).await.expect("response").status()
}

#[tokio::test]
async fn refusals_are_logged_without_secrets() {
    let cap = testkit::captured();
    let (_dir, st) = testkit::state().await;
    let app = rostdav_mfa_api::router().with_state(st.clone());
    let anna = testkit::add_user(&st, "anna").await;
    let token = st.mfa_create_enroll_token(&anna).await.expect("t").token;
    let t = now();
    let soft = testkit::fixture(Opts {
        attestation_level: 0,
        keymaster_level: 0,
        challenge: ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
            .as_ref()
            .to_vec(),
        base: t,
        leaf_validity: (t - 1000, t + 1000),
        ..Opts::default()
    });
    st.set_attestation_roots_for_tests(vec![soft.root.clone()]);
    let request_spki = testkit::spki_b64(&testkit::fixed_key());
    let mut body = json!({
        "enroll_token": token, "device_name": "   ",
        "request_public_key": request_spki,
        "approval_public_key": soft.approval_spki, "key_algorithm": "ES256",
        "attestation_chain": soft.chain, "push_channel": "fcm", "push_token": "push-secret-4711",
    });
    // a blank name is refused before the token is touched; then the attestation is refused
    assert_eq!(
        status_of(&app, body.to_string()).await,
        StatusCode::BAD_REQUEST
    );
    body["device_name"] = json!("Annas Logtest Phone");
    assert_eq!(
        status_of(&app, body.to_string()).await,
        StatusCode::BAD_REQUEST
    );
    // refused before the service: bad JSON and a body over the limit
    assert_eq!(status_of(&app, "{not json").await, StatusCode::BAD_REQUEST);
    assert_eq!(
        status_of(&app, "a".repeat(64 * 1024 + 1)).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let out = String::from_utf8(cap.0.lock().expect("lock").clone()).expect("utf8");
    let refused: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("device registration refused"))
        .collect();
    let line = |reason: &str| -> &str {
        let hits: Vec<&&str> = refused.iter().filter(|l| l.contains(reason)).collect();
        assert_eq!(hits.len(), 1, "{reason}: {refused:#?}");
        hits[0]
    };
    assert!(line("device name is missing").contains("INVALID_REQUEST"));
    assert!(line("key is not hardware backed").contains("ATTESTATION_REJECTED"));
    assert!(line("request body is not valid for this operation").contains("INVALID_REQUEST"));
    assert!(line("The request body is too large.").contains("INVALID_REQUEST"));
    assert_eq!(refused.len(), 4, "{refused:#?}");
    for secret in [
        token.as_str(),
        request_spki.as_str(),
        soft.approval_spki.as_str(),
        "push-secret-4711",
        "Annas Logtest Phone",
        "203.0.113.77",
    ] {
        assert!(!out.contains(secret), "log leaks {secret}");
    }
}
