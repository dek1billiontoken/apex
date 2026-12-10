use std::future::Future;

tokio::task_local! {
    static SESSION_ID: String;
}

pub async fn with_session_id<F, R>(session_id: String, fut: F) -> R
where
    F: Future<Output = R>,
{
    SESSION_ID.scope(session_id, fut).await
}

pub fn session_id_from() -> String {
    SESSION_ID.try_with(|s| s.clone()).unwrap_or_default()
}
