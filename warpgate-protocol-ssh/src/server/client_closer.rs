use std::io;
use std::net::Shutdown;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::FutureExt;
use futures::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Ends a client connection from outside russh.
///
/// Everything else Warpgate can say to a client goes through russh, which
/// cannot act on any of it while its loop is parked in a write the client
/// never drains. [`ClientCloser::close`] fails that write from underneath:
/// it cancels the [`CancellableStream`] russh runs on, which ends the russh
/// session and drops (closes) the socket, and it shuts the socket down
/// through a second OS handle. The shutdown alone is enough on Unix, but on
/// Windows a shutdown through a `WSADuplicateSocket` handle does not wake a
/// write parked on the original, so the cancellation is what ends it there.
pub struct ClientCloser {
    socket: std::net::TcpStream,
    cancel: CancellationToken,
}

impl ClientCloser {
    pub fn new(stream: &TcpStream) -> io::Result<Self> {
        Ok(Self {
            socket: duplicate_socket(stream)?,
            cancel: CancellationToken::new(),
        })
    }

    /// Wraps the stream russh runs on so that [`ClientCloser::close`] ends it.
    pub fn guard<S>(&self, stream: S) -> CancellableStream<S> {
        CancellableStream::new(stream, self.cancel.clone())
    }

    pub fn close(self) {
        let _ = self.socket.shutdown(Shutdown::Both);
        self.cancel.cancel();
    }
}

/// A second OS handle on a connected socket (`dup` on Unix,
/// `WSADuplicateSocket` on Windows); `shutdown` through it affects the original.
fn duplicate_socket(stream: &TcpStream) -> io::Result<std::net::TcpStream> {
    #[cfg(unix)]
    let owned = {
        use std::os::fd::AsFd;
        stream.as_fd().try_clone_to_owned()?
    };
    #[cfg(windows)]
    let owned = {
        use std::os::windows::io::AsSocket;
        stream.as_socket().try_clone_to_owned()?
    };
    Ok(std::net::TcpStream::from(owned))
}

/// A stream whose reads and writes fail once its token is cancelled, even
/// while they are parked on the inner stream.
pub struct CancellableStream<S> {
    inner: S,
    // One per direction, so a read and a write parked in different tasks
    // are both woken.
    read_cancelled: BoxFuture<'static, ()>,
    write_cancelled: BoxFuture<'static, ()>,
}

impl<S> CancellableStream<S> {
    fn new(inner: S, cancel: CancellationToken) -> Self {
        Self {
            inner,
            read_cancelled: cancel.clone().cancelled_owned().boxed(),
            write_cancelled: cancel.cancelled_owned().boxed(),
        }
    }
}

fn aborted() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "connection closed by Warpgate",
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for CancellableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_cancelled.poll_unpin(cx).is_ready() {
            return Poll::Ready(Err(aborted()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CancellableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_cancelled.poll_unpin(cx).is_ready() {
            return Poll::Ready(Err(aborted()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_cancelled.poll_unpin(cx).is_ready() {
            return Poll::Ready(Err(aborted()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_cancelled.poll_unpin(cx).is_ready() {
            return Poll::Ready(Err(aborted()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    use super::ClientCloser;

    /// A write parked on a peer that never reads must fail once the client
    /// is closed; that wake-up is what ends a stalled client.
    #[tokio::test]
    async fn close_releases_parked_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let closer = ClientCloser::new(&server).unwrap();
        let mut server = closer.guard(server);

        let writer = tokio::spawn(async move {
            let chunk = vec![0u8; 65536];
            loop {
                if let Err(e) = server.write_all(&chunk).await {
                    return e;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!writer.is_finished(), "write never parked");

        closer.close();
        tokio::time::timeout(std::time::Duration::from_secs(2), writer)
            .await
            .expect("write still parked after close")
            .unwrap();
    }
}
