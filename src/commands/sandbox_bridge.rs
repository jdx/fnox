use crate::commands::Cli;
use crate::error::{FnoxError, Result};
use std::net::TcpListener;
use std::path::PathBuf;

/// Offer the proxy's Unix socket on a local port and run a command (internal)
///
/// `fnox proxy run` starts this inside its sandbox, where the only network is
/// an empty loopback interface. Most HTTP clients cannot use a proxy on a Unix
/// socket, so this forwards `127.0.0.1:PORT` to SOCKET for as long as COMMAND
/// runs, then exits with the command's status.
#[derive(Debug, usage_rs::Args)]
pub struct SandboxBridgeCommand {
    /// Also offer this port of the host, through the socket beside SOCKET
    #[usage(long, value_name = "PORT")]
    forward: Vec<u16>,

    /// Port to listen on at 127.0.0.1
    #[usage(long, value_name = "PORT")]
    port: u16,

    /// Unix socket of the proxy
    #[usage(long, value_name = "PATH")]
    socket: PathBuf,

    /// Command to run, with its arguments
    #[usage(arg, double_dash = "automatic")]
    command: Vec<String>,
}

impl SandboxBridgeCommand {
    pub async fn run(&self, _cli: &Cli) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;

            if self.command.is_empty() {
                return Err(FnoxError::CommandNotSpecified);
            }
            offer(listen(self.port)?, self.socket.clone())?;
            for &port in &self.forward {
                let dir = self.socket.parent().unwrap_or(std::path::Path::new("/"));
                offer(listen(port)?, crate::sandbox::port_socket(dir, port))?;
            }

            let status = std::process::Command::new(&self.command[0])
                .args(&self.command[1..])
                .status()
                .map_err(|source| FnoxError::CommandExecutionFailed {
                    command: self.command.join(" "),
                    source,
                })?;
            std::process::exit(
                status
                    .code()
                    .or_else(|| status.signal().map(|signal| 128 + signal))
                    .unwrap_or(1),
            );
        }
        #[cfg(not(unix))]
        {
            let _ = (&self.port, &self.socket, &self.forward, &self.command);
            Err(FnoxError::Config(
                "sandbox-bridge is only available on Unix".to_string(),
            ))
        }
    }
}

#[cfg(unix)]
pub(crate) fn listen(port: u16) -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
        .map_err(|error| FnoxError::Config(format!("failed to listen on port {port}: {error}")))
}

/// Forwards connections to `listener` to the Unix socket for as long as the
/// process runs.
#[cfg(unix)]
pub(crate) fn offer(listener: TcpListener, socket: PathBuf) -> Result<()> {
    let port = listener.local_addr().map_or(0, |address| address.port());
    accept_each(
        port,
        move || listener.accept(),
        move |(client, _)| {
            let socket = socket.clone();
            Some(move || {
                if let Ok(upstream) = std::os::unix::net::UnixStream::connect(socket) {
                    relay(upstream, client);
                }
            })
        },
    )
}

/// As [`offer`], for a listener that other users of the machine can reach:
/// forwards at most `limit` connections at once, and leaves more waiting.
#[cfg(unix)]
pub(crate) fn offer_at_most(limit: usize, listener: TcpListener, socket: PathBuf) -> Result<()> {
    use std::sync::{Arc, Mutex, PoisonError, mpsc};

    /// One connection's place in the channel, which holds `limit`.
    struct Place(Arc<Mutex<mpsc::Receiver<()>>>);
    impl Drop for Place {
        fn drop(&mut self) {
            let taken = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = taken.try_recv();
        }
    }

    let port = listener.local_addr().map_or(0, |address| address.port());
    let (take, taken) = mpsc::sync_channel(limit);
    let taken = Arc::new(Mutex::new(taken));
    accept_each(
        port,
        move || {
            // Waits for a free place. `taken` lives as long as this closure.
            let _ = take.send(());
            let place = Place(taken.clone());
            listener.accept().map(|(client, _)| (client, place))
        },
        move |(client, place)| {
            let socket = socket.clone();
            Some(move || {
                if let Ok(upstream) = std::os::unix::net::UnixStream::connect(socket) {
                    relay(upstream, client);
                }
                drop(place);
            })
        },
    )
}

/// Accepts connections on a thread of its own, running what `worker` returns
/// for each on another. A connection is dropped when `worker` returns nothing
/// or no thread can be made, and the listener carries on.
#[cfg(unix)]
pub(crate) fn accept_each<C, W>(
    port: u16,
    mut accept: impl FnMut() -> std::io::Result<C> + Send + 'static,
    mut worker: impl FnMut(C) -> Option<W> + Send + 'static,
) -> Result<()>
where
    W: FnOnce() + Send + 'static,
{
    let serve = move || {
        loop {
            let client = match accept() {
                Ok(client) => client,
                Err(error) => {
                    tracing::warn!("forwarding port {port} failed: {error}");
                    // Errors such as EMFILE persist; back off instead of spinning.
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
            };
            if let Some(work) = worker(client)
                && let Err(error) = std::thread::Builder::new().spawn(work)
            {
                tracing::warn!("forwarding port {port} failed: {error}");
            }
        }
    };
    std::thread::Builder::new()
        .spawn(serve)
        .map(drop)
        .map_err(|error| FnoxError::Config(format!("failed to forward port {port}: {error}")))
}

/// Copies both ways between `unix` and `tcp` until both directions end.
#[cfg(unix)]
pub(crate) fn relay(unix: std::os::unix::net::UnixStream, tcp: std::net::TcpStream) {
    use std::net::Shutdown;

    let (Ok(mut tcp_reader), Ok(mut unix_writer)) = (tcp.try_clone(), unix.try_clone()) else {
        return;
    };
    let (mut unix_reader, mut tcp_writer) = (unix, tcp);
    // With no thread to be had, give up on this connection rather than panic.
    let Ok(upload) = std::thread::Builder::new().spawn(move || {
        let _ = std::io::copy(&mut tcp_reader, &mut unix_writer);
        let _ = unix_writer.shutdown(Shutdown::Write);
    }) else {
        return;
    };
    let _ = std::io::copy(&mut unix_reader, &mut tcp_writer);
    let _ = tcp_writer.shutdown(Shutdown::Write);
    let _ = upload.join();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::time::Duration;

    #[test]
    fn connections_over_the_limit_wait_for_a_place() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("p.sock");
        // Says one byte to each connection, then keeps it until it ends
        let upstream = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            for client in upstream.incoming() {
                let mut client = client.unwrap();
                std::thread::spawn(move || {
                    client.write_all(b"x").unwrap();
                    let _ = client.read(&mut [0]);
                });
            }
        });
        let listener = listen(0).unwrap();
        let address = listener.local_addr().unwrap();
        offer_at_most(2, listener, socket).unwrap();

        let connect = || {
            let client = std::net::TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            client
        };
        let (mut first, mut second) = (connect(), connect());
        first.read_exact(&mut [0]).unwrap();
        second.read_exact(&mut [0]).unwrap();
        let mut third = connect();
        third
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let error = third.read_exact(&mut [0]).unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{error}"
        );
        drop(first);
        third
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        third.read_exact(&mut [0]).unwrap();
    }
}
