//! Direct browser WebSocket transport for the Snowflake bridge.

use crate::error::{Result, TorError};
use crate::kcp_stream::{KcpConfig, KcpStream};
use crate::smux::SmuxStream;
use crate::turbotunnel::{Dial, TurboSession};
use crate::websocket::WebSocketStream;
use futures::{AsyncRead, AsyncWrite, FutureExt};
use send_wrapper::SendWrapper;
use std::borrow::Cow;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use subtle_tls::TlsStream;

type SnowflakeWsStack = SmuxStream<KcpStream<TurboSession<WebSocketStream>>>;

pub(crate) struct SnowflakeWsStream {
    /// The stack holds browser objects, which are not `Send`, and tor-proto
    /// asks for a `Send` channel stream. The wrapper supplies it, and panics
    /// if the stream is ever used or dropped off the thread that made it,
    /// which a single-threaded browser never does.
    inner: SendWrapper<TlsStream<SnowflakeWsStack>>,
}

impl SnowflakeWsStream {
    pub(crate) async fn connect(url: &str) -> Result<Self> {
        let url: Rc<str> = url.into();
        let dial: Dial<WebSocketStream> = Rc::new(move || {
            let url = url.clone();
            async move { WebSocketStream::connect(&url).await }.boxed_local()
        });
        let session = TurboSession::open(dial).await?;
        let kcp = KcpStream::new(session, KcpConfig::default());
        let mut smux = SmuxStream::with_stream_id(kcp, 3);
        smux.initialize().await?;
        // Tor authenticates the bridge through its CERTS cells, so the TLS
        // layer only has to exist; the SNI is filler.
        let inner = TlsStream::connect(smux, "www.example.com")
            .await
            .map_err(|error| TorError::tls(format!("Snowflake TLS failed: {error}")))?;
        Ok(Self {
            inner: SendWrapper::new(inner),
        })
    }
}

impl tor_rtcompat::StreamOps for SnowflakeWsStream {}

impl tor_rtcompat::CertifiedConn for SnowflakeWsStream {
    fn peer_certificate(&self) -> io::Result<Option<Cow<'_, [u8]>>> {
        Ok(self.inner.peer_certificate().map(Cow::Borrowed))
    }

    fn own_certificate(&self) -> io::Result<Option<Cow<'_, [u8]>>> {
        Ok(None)
    }

    fn export_keying_material(
        &self,
        length: usize,
        _label: &[u8],
        _context: Option<&[u8]>,
    ) -> io::Result<Vec<u8>> {
        tracing::warn!("export_keying_material is not implemented for browser Snowflake TLS");
        Ok(vec![0_u8; length])
    }
}

impl AsyncRead for SnowflakeWsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for SnowflakeWsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(context)
    }

    fn poll_close(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_close(context)
    }
}
