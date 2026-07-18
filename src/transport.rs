//! WebSocket transport layer.
//!
//! All reads and writes go through this layer as WebSocket text frames.
//! This module does NOT handle encryption — that is layered on top.

use std::sync::Arc;
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

pub struct WsTransport {
    rx: mpsc::Receiver<String>,
    tx: Arc<Mutex<mpsc::Sender<String>>>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl WsTransport {
    pub async fn connect(url: &str) -> Result<Self> {
        tracing::info!(url = url, "transport: opening channel");
        let (ws_stream, _response) = tokio_tungstenite::connect_async(url)
            .await
            .with_context(|| format!("transport: channel open failed — {}", url))?;
        tracing::info!("transport: channel established");
        Self::from_stream(ws_stream).await
    }

    pub async fn from_stream(
        ws_stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    ) -> Result<Self> {
        let (sink, stream) = ws_stream.split();
        let (msg_tx, msg_rx) = mpsc::channel::<String>(256);
        let (write_tx, mut write_rx) = mpsc::channel::<String>(256);

        let reader_task = tokio::spawn(async move {
            let mut stream = stream;
            while let Some(result) = stream.next().await {
                match result {
                    Ok(Message::Text(text)) => {
                        if msg_tx.send(text).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Close(_)) => {
                        tracing::warn!("transport: channel closed by remote");
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "transport: read error");
                        break;
                    }
                }
            }
        });

        let writer_task = tokio::spawn(async move {
            let mut sink = sink;
            while let Some(msg) = write_rx.recv().await {
                if let Err(e) = sink.send(Message::Text(msg)).await {
                    tracing::warn!(error = %e, "transport: write error");
                    break;
                }
            }
        });

        Ok(WsTransport {
            rx: msg_rx,
            tx: Arc::new(Mutex::new(write_tx)),
            _tasks: vec![reader_task, writer_task],
        })
    }

    pub async fn send(&self, line: &str) -> Result<()> {
        let tx = self.tx.lock().await;
        tx.send(line.to_string())
            .await
            .context("transport: send channel closed")?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Option<String> {
        self.rx.recv().await
    }
}
