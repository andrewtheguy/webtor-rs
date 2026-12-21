//! A browser Tor client for v3 onion services, without TLS.
//!
//! The client enters the network through a Snowflake bridge and only ever
//! builds circuits to onion services: it never uses an exit, so there is no
//! clearnet TLS to terminate inside WASM and no server certificate to check.
//! The onion address commits to the service key and the circuit is encrypted
//! end to end, which is why `http://` and `ws://` are the two schemes it
//! carries and `https://`/`wss://` are refused rather than tolerated.
//!
//! [`TorClient`] issues HTTP requests ([`TorClient::send`]), opens raw onion
//! streams ([`TorClient::open_stream`]) and, through [`onion_websocket`],
//! speaks RFC 6455 over one.

#![forbid(unsafe_code)]

mod authority;
mod bridge;
mod circuit;
mod client;
mod config;
mod dir_http;
mod directory;
mod error;
mod global_scope;
mod http;
mod kcp_stream;
mod onion;
mod onion_service;
mod onion_url;
pub mod onion_websocket;
mod relay;
mod retry;
mod smux;
mod snowflake_broker;
mod snowflake_webrtc;
mod snowflake_ws;
mod time;
mod turbo;
mod turbotunnel;
mod wasm_runtime;
mod wasm_runtime_unsupported;
mod webrtc_stream;
mod websocket;

pub use client::TorClient;
pub use config::{BridgeType, LogType, TorClientOptions};
pub use directory::{DirectoryDescription, describe_directory};
pub use error::{Result, TorError};
pub use http::{DEFAULT_MAX_RESPONSE_BYTES, HttpRequest, HttpResponse};
pub use onion_service::{OnionService, OnionServiceOptions};
pub use onion_url::{OnionUrl, is_onion_host};
pub use onion_websocket::{
    WebSocketConnection, WebSocketMessage, WebSocketReader, WebSocketWriter,
};
pub use retry::with_timeout;
pub use tor_proto::client::stream::{DataReader, DataStream, DataWriter};
pub use webrtc_stream::PeerConnectionClass;
