use crate::config::Config;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{rt::{TokioIo, TokioTimer}, service::TowerToHyperService};
use std::{future::Future, io, pin::Pin, sync::Arc, task::{Context, Poll}, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::{watch, Semaphore},
    task::JoinSet,
    time::{sleep, Sleep},
};

struct WriteDeadline<T> {
    inner: T,
    timeout: Duration,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<T> WriteDeadline<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        Self { inner, timeout, timer: None }
    }

    fn track_write(&mut self, cx: &mut Context<'_>, result: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if result.is_ready() {
            self.timer = None;
            return result;
        }
        let timer = self.timer.get_or_insert_with(|| Box::pin(sleep(self.timeout)));
        if timer.as_mut().poll(cx).is_ready() {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP response write timed out")))
        } else {
            Poll::Pending
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteDeadline<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteDeadline<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.track_write(cx, result)
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.track_write(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub connections: usize,
    pub header_timeout: Duration,
    pub write_timeout: Duration,
    pub header_bytes: usize,
    pub shutdown_timeout: Duration,
}

impl Limits {
    pub(crate) fn from_config(config: &Config) -> Self {
        Self {
            connections: config.connection_limit,
            header_timeout: Duration::from_secs(config.header_timeout_seconds),
            write_timeout: Duration::from_secs(config.write_timeout_seconds),
            header_bytes: config.max_header_bytes,
            shutdown_timeout: Duration::from_secs(config.shutdown_timeout_seconds),
        }
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    app: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.connections));
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            accepted = async {
                let permit = Arc::clone(&slots).acquire_owned().await
                    .expect("connection semaphore is never closed");
                let (socket, _) = listener.accept().await?;
                Ok::<_, io::Error>((socket, permit))
            } => {
                match accepted {
                    Ok((socket, permit)) => {
                        let _ = socket.set_nodelay(true);
                        let service = TowerToHyperService::new(app.clone());
                        let mut stopped = stopped.clone();
                        connections.spawn(async move {
                            let _permit = permit;
                            let mut builder = http1::Builder::new();
                            builder.timer(TokioTimer::new())
                                .header_read_timeout(Some(limits.header_timeout))
                                .max_buf_size(limits.header_bytes);
                            let io = WriteDeadline::new(socket, limits.write_timeout);
                            let connection = builder.serve_connection(TokioIo::new(io), service);
                            tokio::pin!(connection);
                            tokio::select! {
                                _ = &mut connection => {},
                                _ = stopped.changed() => {
                                    connection.as_mut().graceful_shutdown();
                                    let _ = connection.await;
                                }
                            }
                        });
                    }
                    Err(error) => {
                        eprintln!("TCP accept failed: {:?}", error.kind());
                        tokio::select! {
                            _ = &mut shutdown => break,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {},
                        }
                    }
                }
            }
        }
    }

    drop(listener);
    let _ = stop.send(true);
    if tokio::time::timeout(limits.shutdown_timeout, async {
        while connections.join_next().await.is_some() {}
    }).await.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn blocked_write_times_out_without_periodic_wakeups() {
        let (socket, mut peer) = tokio::io::duplex(4);
        let mut socket = WriteDeadline::new(socket, Duration::from_secs(1));
        assert!(socket.timer.is_none());
        socket.write_all(b"1234").await.unwrap();
        assert!(socket.timer.is_none());
        let result = socket.write_all(b"5").await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"1234");
    }
}
