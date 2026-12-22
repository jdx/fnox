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
            offer(self.port, self.socket.clone())?;
            for &port in &self.forward {
                offer(port, crate::sandbox::port_socket(&self.socket, port))?;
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

/// Forwards `127.0.0.1:port` to the Unix socket for as long as the process
/// runs.
#[cfg(unix)]
fn offer(port: u16, socket: PathBuf) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|error| FnoxError::Config(format!("failed to listen on port {port}: {error}")))?;
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let socket = socket.clone();
            std::thread::spawn(move || {
                if let Ok(upstream) = std::os::unix::net::UnixStream::connect(socket) {
                    relay(upstream, client);
                }
            });
        }
    });
    Ok(())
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
