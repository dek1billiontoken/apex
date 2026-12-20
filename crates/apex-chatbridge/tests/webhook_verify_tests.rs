use apex_chatbridge::webhook_verify::{
    validate_teams_service_url, verify_slack_signature, ApprovalCard, VerifyError,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;

fn sign_slack(secret: &str, ts: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(b"v0:");
    mac.update(ts.as_bytes());
    mac.update(b":");
    mac.update(body);
    format!("v0={}", hex::encode(mac.finalize().into_bytes()))
}

#[test]
fn slack_hmac_valid_tampered_and_replay() {
    let secret = "super-secret-signing-key";
    let body = br#"payload={"type":"block_actions"}"#;
    let now = 1_766_200_000_i64;
    let ts = now.to_string();
    let sig = sign_slack(secret, &ts, body);

    assert!(verify_slack_signature(secret, &ts, &sig, body, now).is_ok());

    // Tampered body must fail
    let err = verify_slack_signature(secret, &ts, &sig, b"payload=tampered", now).unwrap_err();
    assert_eq!(err, VerifyError::InvalidSignature);

    // Stale timestamp (> 300s) must fail replay check
    let old_ts = (now - 400).to_string();
    let old_sig = sign_slack(secret, &old_ts, body);
    let err = verify_slack_signature(secret, &old_ts, &old_sig, body, now).unwrap_err();
    assert!(matches!(err, VerifyError::ReplayWindowExceeded { .. }));
}

#[test]
fn teams_service_url_ssrf_guard() {
    assert!(validate_teams_service_url("https://smba.trafficmanager.net/amer/").is_ok());
    assert!(validate_teams_service_url("https://eastus.botframework.com/v3/").is_ok());
    assert!(validate_teams_service_url("http://smba.trafficmanager.net/amer/").is_err());
    assert!(validate_teams_service_url("https://169.254.169.254/latest/meta-data/").is_err());
    assert!(validate_teams_service_url("https://evil.example.com/botframework.com").is_err());
}

#[test]
fn approval_cards_redact_secrets_and_disable_discord_mentions() {
    let card = ApprovalCard {
        pending_id: 77,
        tool_name: "http_request".to_string(),
        risk_level: "critical".to_string(),
        summary: "Authorization: Bearer sk-live-secret-token-1234567890".to_string(),
        reasons: vec!["tainted_escalation".to_string()],
        expires_at: Utc::now(),
        detail_url: "https://apex.local/intercept/77".to_string(),
    };
    let secrets = vec!["sk-live-secret-token-1234567890".to_string()];

    let slack = card.to_slack_blocks(&secrets).to_string();
    assert!(!slack.contains("sk-live-secret-token-1234567890"));
    assert!(slack.contains("apex:decide:77:allow"));

    let discord = card.to_discord_payload(&secrets);
    assert_eq!(discord["allowed_mentions"]["parse"], serde_json::json!([]));
    assert!(!discord.to_string().contains("sk-live-secret-token-1234567890"));

    let teams = card.to_teams_adaptive_card(&secrets);
    assert_eq!(teams["type"], "AdaptiveCard");
    assert!(!teams.to_string().contains("sk-live-secret-token-1234567890"));
}
