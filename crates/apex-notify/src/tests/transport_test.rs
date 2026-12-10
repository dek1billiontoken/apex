use crate::http::NOTIFY_TRANSPORT_USES_PROXY;

#[test]
fn test_notify_transport_ignores_environment_proxy() {
    assert!(
        !NOTIFY_TRANSPORT_USES_PROXY,
        "notification transport must dial the target, not an environment proxy"
    );
}
