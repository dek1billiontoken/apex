pub mod bridge;
pub mod config;
pub mod interactions;
pub mod outbound;
pub mod router;
pub mod telegram;
pub mod webhook_verify;

pub use bridge::{
    get_transport, kinds, normalize_allowed_chats, normalize_allowed_users, Button, Identity,
    Transport, Update, CHAT_TYPE_PRIVATE, MAX_ALLOWED_CHATS, MAX_ALLOWED_USERS,
};
pub use config::{mask_config, prepare_config_update};
pub use outbound::{safe_text, CODE_OMITTED, REDACTED};
pub use router::{
    Access, CallbackFn, CallbackReply, Command, CommandFn, Decision, Request, Router,
    MAX_UPDATE_AGE,
};
pub use telegram::{ChatBridgeError, RetryAfterError, TelegramTransport, KIND_TELEGRAM};

#[cfg(test)]
mod tests;
