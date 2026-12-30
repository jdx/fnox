//! Stands in for `watch.rs` where no sandbox needs a watch: `sandbox-exec`
//! denies access by path, whatever file is there.
use std::io;

// The fields keep these from being unit structs, which Clippy wants written
// without the `default()` that the real types need.
#[derive(Default)]
pub struct Protections(());

#[derive(Default)]
pub struct Watch(());

impl Protections {
    pub fn watch(self, _child: &tokio::process::Child) -> io::Result<Watch> {
        Ok(Watch::default())
    }
}

impl Watch {
    pub async fn failed(&mut self) -> io::Error {
        std::future::pending().await
    }
}
