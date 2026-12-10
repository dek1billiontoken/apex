use axum::response::sse::Event;
use futures::stream::{self, Stream};
use serde_json::Value;
use std::convert::Infallible;
use tokio::sync::broadcast;

/// Default channel capacity for SSE/WebSocket event streams.
const CHANNEL_CAP: usize = 512;

#[derive(Debug, Clone)]
pub struct BroadcastEvent {
    pub event: String,
    pub data: Value,
}

#[derive(Debug)]
pub struct Broadcaster {
    activity_tx: broadcast::Sender<BroadcastEvent>,
    traffic_tx: broadcast::Sender<BroadcastEvent>,
    browser_tx: broadcast::Sender<BroadcastEvent>,
    side_tx: broadcast::Sender<BroadcastEvent>,
}

impl Default for Broadcaster {
    fn default() -> Self {
        Self::new()
    }
}

impl Broadcaster {
    pub fn new() -> Self {
        let (activity_tx, _) = broadcast::channel(CHANNEL_CAP);
        let (traffic_tx, _) = broadcast::channel(CHANNEL_CAP);
        let (browser_tx, _) = broadcast::channel(CHANNEL_CAP);
        let (side_tx, _) = broadcast::channel(CHANNEL_CAP);
        Self {
            activity_tx,
            traffic_tx,
            browser_tx,
            side_tx,
        }
    }

    pub fn publish_activity(&self, event: impl Into<String>, data: Value) {
        let _ = self.activity_tx.send(BroadcastEvent {
            event: event.into(),
            data,
        });
    }

    pub fn subscribe_activity(&self) -> broadcast::Receiver<BroadcastEvent> {
        self.activity_tx.subscribe()
    }

    pub fn publish_traffic(&self, event: impl Into<String>, data: Value) {
        let _ = self.traffic_tx.send(BroadcastEvent {
            event: event.into(),
            data,
        });
    }

    pub fn subscribe_traffic(&self) -> broadcast::Receiver<BroadcastEvent> {
        self.traffic_tx.subscribe()
    }

    pub fn publish_browser(&self, event: impl Into<String>, data: Value) {
        let _ = self.browser_tx.send(BroadcastEvent {
            event: event.into(),
            data,
        });
    }

    pub fn subscribe_browser(&self) -> broadcast::Receiver<BroadcastEvent> {
        self.browser_tx.subscribe()
    }

    pub fn publish_side(&self, event: impl Into<String>, data: Value) {
        let _ = self.side_tx.send(BroadcastEvent {
            event: event.into(),
            data,
        });
    }

    pub fn subscribe_side(&self) -> broadcast::Receiver<BroadcastEvent> {
        self.side_tx.subscribe()
    }
}

pub fn sse_broadcast_stream(
    rx: broadcast::Receiver<BroadcastEvent>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let event = Event::default().event(ev.event).data(ev.data.to_string());
                    return Some((Ok(event), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}
