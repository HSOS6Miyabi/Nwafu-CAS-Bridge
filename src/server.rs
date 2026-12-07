use crate::config::Config;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{rt::{TokioIo, TokioTimer}, service::TowerToHyperService};
use std::{future::Future, io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::{watch, Semaphore}, task::JoinSet};

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub connections: usize,
    pub header_timeout: Duration,
    pub header_bytes: usize,
    pub shutdown_timeout: Duration,
}

impl Limits {
    pub(crate) fn from_config(config: &Config) -> Self {
        Self {
            connections: config.connection_limit,
            header_timeout: Duration::from_secs(config.header_timeout_seconds),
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
                            let connection = builder.serve_connection(TokioIo::new(socket), service);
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
