//! Passing a client's request body on while it is still arriving.

use super::server::write_error;
use super::*;
use std::future::Future;
use std::pin::pin;
use std::time::Duration;
use tokio::io::AsyncBufRead;
use tokio::sync::{mpsc, watch};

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

/// How far the client's answer is while its body may still be arriving
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Progress {
    Unanswered,
    Answering,
    Answered,
}

/// Reads the client's body to its end and passes it to `upstream`.
///
/// Until the client is being answered, an error ends this, and is returned
/// with the body so that [`reject`] can answer. After that, everything the
/// client sends is read whatever happens to it, since a client may read
/// nothing until it has sent it all: once the upstream stops taking the body,
/// or the body is over its limit, the rest is dropped.
pub(super) async fn send_body<R>(
    mut body: BodyReader<R>,
    upstream: BodySender,
    mut progress: watch::Receiver<Progress>,
) -> std::result::Result<(), (HttpReadError, BodyReader<R>)>
where
    R: AsyncBufRead + Unpin,
{
    let mut passing = true;
    loop {
        let piece = match body.next().await {
            Ok(piece) => piece,
            Err(HttpReadError::BodyTooLarge { .. })
                if *progress.borrow() > Progress::Unanswered =>
            {
                passing = false;
                body.lift_limit();
                continue;
            }
            Err(error) => return Err((error, body)),
        };
        let ended = piece.is_none();
        if passing {
            passing = tokio::select! {
                sent = upstream.send(piece) => sent.is_ok(),
                () = no_longer_wanted(&mut progress) => false,
            };
        }
        if ended {
            break;
        }
    }
    if !passing {
        // Dropping `upstream` aborts the request, and the answer with it
        let _ = progress.wait_for(|p| *p == Progress::Answered).await;
    }
    Ok(())
}

/// Resolves once an upstream that isn't taking the body can be taken to have
/// stopped reading: when it has answered, or some time after it began to.
async fn no_longer_wanted(progress: &mut watch::Receiver<Progress>) {
    let _ = progress.wait_for(|p| *p > Progress::Unanswered).await;
    let answered = progress.wait_for(|p| *p == Progress::Answered);
    let _ = tokio::time::timeout(LINGER, answered).await;
}

/// Finishes `answer` while the client may still be sending its body. A client
/// that reads nothing until it has sent everything would otherwise block both
/// sides.
pub(super) async fn answer_during<T, U>(
    answer: impl Future<Output = T>,
    upload: impl Future<Output = U>,
    progress: &watch::Sender<Progress>,
) -> T {
    let mut answer = pin!(answer);
    let mut upload = pin!(upload);
    let mut uploading = true;
    progress.send_replace(Progress::Answering);
    let answered = loop {
        tokio::select! {
            answered = &mut answer => break answered,
            _ = &mut upload, if uploading => uploading = false,
        }
    };
    progress.send_replace(Progress::Answered);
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
    let discard = async { while let Ok(Some(_)) = body.next().await {} };
    let (progress, _) = watch::channel(Progress::Unanswered);
    answer_during(answer, discard, &progress).await
}
