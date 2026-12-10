use parking_lot::Mutex;
use std::time::{Duration, Instant};

const READY_CACHE_TTL: Duration = Duration::from_secs(1);
const READY_PING_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct ReadyCache {
    state: Mutex<Option<(Instant, bool)>>,
}

impl ReadyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn check(&self, db: Option<&apex_db::DB>) -> bool {
        {
            let guard = self.state.lock();
            if let Some((checked, ready)) = *guard {
                if checked.elapsed() < READY_CACHE_TTL {
                    return ready;
                }
            }
        }

        let ready = match db {
            Some(db) => {
                let fut = sqlx::query("SELECT 1").execute(&db.pool);
                matches!(tokio::time::timeout(READY_PING_TIMEOUT, fut).await, Ok(Ok(_)))
            }
            None => false,
        };

        let mut guard = self.state.lock();
        *guard = Some((Instant::now(), ready));
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ready_cache_none_db_returns_false_and_caches() {
        let cache = ReadyCache::new();
        assert!(!cache.check(None).await);
        // Second call within TTL hits cached value
        assert!(!cache.check(None).await);
    }
}
