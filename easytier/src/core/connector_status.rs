//! Read-only, local connector snapshots for a single managed Windows instance.
use std::{sync::Arc, time::Duration};

use easytier_core::connectivity::manual::ManualConnectorSnapshot;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;
use windows::{
    Win32::{
        Foundation::HLOCAL,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
    },
    core::{Owned, w},
};

use crate::instance::factory::NativeInstanceManager;

pub(super) fn start(manager: Arc<NativeInstanceManager>) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        let name = format!(r"\\.\pipe\EasyTier-Connectors-v1-{}", std::process::id());
        let result = serve(&name, || {
            let instances = manager.instances();
            let [instance] = instances.as_slice() else {
                return None;
            };
            Some(instance.list_connectors())
        })
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "connector status pipe unavailable");
        }
    }))
}

fn listen(name: &str, first: bool) -> anyhow::Result<NamedPipeServer> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // Only SYSTEM, administrators and the owner can open this local pipe.
    // The descriptor stays alive until CreateNamedPipeW copies it.
    let _security = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
        Owned::new(HLOCAL(descriptor.0))
    };
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        ..Default::default()
    };
    let pipe = unsafe {
        ServerOptions::new()
            .reject_remote_clients(true)
            .first_pipe_instance(first)
            .out_buffer_size(4096)
            .in_buffer_size(64)
            .create_with_security_attributes_raw(name, std::ptr::from_mut(&mut attributes).cast())?
    };
    Ok(pipe)
}

fn response(connectors: Vec<ManualConnectorSnapshot>) -> Option<Vec<u8>> {
    let mut entries = Vec::new();
    for connector in connectors {
        let url = &connector.url;
        if !matches!(url.scheme(), "tcp" | "udp")
            || !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            continue;
        }
        entries.push(serde_json::json!({
            "url": url.as_str(),
            "status": connector.status,
            "error": connector.last_error,
        }));
    }
    let mut body = serde_json::to_vec(&entries).ok()?;
    body.push(b'\n');
    (body.len() <= 4096).then_some(body)
}

async fn serve(
    name: &str,
    snapshot: impl Fn() -> Option<Vec<ManualConnectorSnapshot>>,
) -> anyhow::Result<()> {
    let mut listener = listen(name, true)?;
    loop {
        listener.connect().await?;
        // Keep the name reserved and a fresh instance available for the next reader.
        let mut client = std::mem::replace(&mut listener, listen(name, false)?);
        let body = snapshot()
            .and_then(response)
            .unwrap_or_else(|| b"null\n".to_vec());
        let _ = timeout(Duration::from_secs(1), async {
            client.write_all(&body).await?;
            // Dropping the pipe before the client has read the reply can discard it.
            client.read(&mut [0u8; 1]).await
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use easytier_core::connectivity::manual::{ManualConnectorFailure, ManualConnectorStatus};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{io::AsyncBufReadExt, net::windows::named_pipe::ClientOptions};

    #[tokio::test]
    async fn queries_only_on_connect_and_serves_fresh_results() {
        let name = format!(r"\\.\pipe\EasyTier-Connectors-Test-{}", std::process::id());
        let calls = AtomicUsize::new(0);
        let server = serve(&name, || {
            let first = calls.fetch_add(1, Ordering::Relaxed) == 0;
            Some(vec![ManualConnectorSnapshot {
                url: "udp://node.example:11010".parse().unwrap(),
                status: if first {
                    ManualConnectorStatus::Disconnected
                } else {
                    ManualConnectorStatus::Connected
                },
                last_error: first.then_some(ManualConnectorFailure::Timeout),
            }])
        });
        let reader = async {
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            for expected in ["disconnected", "connected"] {
                let client = ClientOptions::new().write(false).open(&name).unwrap();
                let mut line = String::new();
                tokio::io::BufReader::new(client)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(reply[0]["status"], expected);
                assert_eq!(reply[0]["url"], "udp://node.example:11010");
            }
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        };
        tokio::select! {
            biased;
            result = server => panic!("server exited: {result:?}"),
            _ = reader => (),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("pipe timed out"),
        }
    }
}
