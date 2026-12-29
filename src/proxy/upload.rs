//! Passing a client's request body on while it is still arriving.

use super::server::write_error;
use super::*;
use std::future::Future;
use std::pin::pin;
use std::time::Duration;
use tokio::io::AsyncBufRead;
use tokio::sync::mpsc;

/// How long to keep reading a body nobody wants after answering early.
/// Closing with unread data can reset the connection, and the client would
/// then lose the answer.
const LINGER: Duration = Duration::from_secs(5);

/// Where [`send_body`] puts the pieces. `None` marks the end, so that a
/// sender dropped without it is not mistaken for a complete body.
pub(super) type BodySender = mpsc::Sender<Option<Vec<u8>>>;

/// A body for the upstream request, and where to put its pieces.
pub(super) fn streamed_body() -> (BodySender, reqwest::Body) {
    let (sender, receiver) = mpsc::channel(1);
    let pieces = futures::stream::try_unfold(
        receiver,
        |mut receiver: mpsc::Receiver<Option<Vec<u8>>>| async move {
            match receiver.recv().await {
                Some(Some(piece)) => Ok(Some((piece, receiver))),
                Some(None) => Ok(None),
                // Fails the upstream request instead of ending its body
                None => Err(std::io::Error::other("the request body was cut short")),
            }
        },
    );
    (sender, reqwest::Body::wrap_stream(pieces))
}

/// Reads the client's body to its end and passes it to `upstream`. Once that
/// stops taking the body, the rest is read and dropped. Returns the body with
/// an error, so the client can be answered with [`reject`].
pub(super) async fn send_body<R>(
    mut body: BodyReader<R>,
    mut upstream: Option<BodySender>,
) -> std::result::Result<(), (HttpReadError, BodyReader<R>)>
where
    R: AsyncBufRead + Unpin,
{
    loop {
        let piece = match body.next().await {
            Ok(Some(piece)) => piece,
            Ok(None) => break,
            Err(error) => return Err((error, body)),
        };
        if let Some(sender) = &upstream
            && sender.send(Some(piece)).await.is_err()
        {
            upstream = None;
        }
    }
    if let Some(sender) = upstream {
        let _ = sender.send(None).await;
    }
    Ok(())
}

/// Finishes `answer` while the client may still be sending its body. A client
/// that reads nothing until it has sent everything would otherwise block both
/// sides.
pub(super) async fn answer_during<T, U>(
    answer: impl Future<Output = T>,
    upload: impl Future<Output = U>,
) -> T {
    let mut answer = pin!(answer);
    let mut upload = pin!(upload);
    let mut uploading = true;
    let answered = loop {
        tokio::select! {
            answered = &mut answer => break answered,
            _ = &mut upload, if uploading => uploading = false,
        }
    };
    if uploading {
        let _ = tokio::time::timeout(LINGER, upload).await;
    }
    answered
}

/// Answers a request with an error, without passing its body on. `unread` is
/// what the client may still send of it.
pub(super) async fn reject<W, R>(
    client: &mut W,
    unread: Option<BodyReader<R>>,
    status: u16,
    reason: &str,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    let answer = write_error(client, status, reason);
    let Some(mut body) = unread else {
        return answer.await;
    };
    body.lift_limit();
    answer_during(answer, send_body(body, None)).await
}
