use std::{
    io::ErrorKind,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::SystemTime,
};

#[cfg(windows)]
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{OpenEventW, WaitForSingleObject, SYNCHRONIZATION_SYNCHRONIZE},
    },
    core::PCWSTR,
};

use easytier_core::peers::credential_manager::{CredentialStorage, CredentialStorageUpdate};

struct FileCredentialStorage {
    path: PathBuf,
    last_stamp: Mutex<Option<FileStamp>>,
    #[cfg(windows)]
    reload_event: Option<ReloadEvent>,
}

#[cfg(windows)]
struct ReloadEvent {
    handle: isize,
}

#[cfg(windows)]
unsafe impl Send for ReloadEvent {}

#[cfg(windows)]
unsafe impl Sync for ReloadEvent {}

#[cfg(windows)]
impl Drop for ReloadEvent {
    fn drop(&mut self) {
        unsafe { let _ = CloseHandle(HANDLE(self.handle as *mut _)); }
    }
}

#[cfg(windows)]
impl ReloadEvent {
    fn open(name: &str) -> anyhow::Result<Self> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wide.as_ptr()))? };
        Ok(Self { handle: handle.0 as isize })
    }

    fn wait(&self) -> anyhow::Result<bool> {
        // Keep shutdown responsive while waiting for the event. This timeout
        // does not inspect the credential file.
        let result = unsafe { WaitForSingleObject(HANDLE(self.handle as *mut _), 1_000) };
        if result == WAIT_OBJECT_0 {
            return Ok(true);
        }
        if result == WAIT_TIMEOUT {
            return Ok(false);
        }
        Err(anyhow::anyhow!("credential reload event wait failed"))
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl CredentialStorage for FileCredentialStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                *self.last_stamp.lock().unwrap() = None;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let stamp = FileStamp {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        };
        let serialized = std::fs::read_to_string(&self.path)?;
        tracing::info!(path = %self.path.display(), "loaded credentials");
        *self.last_stamp.lock().unwrap() = Some(stamp);
        Ok(Some(serialized))
    }

    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
        std::fs::write(&self.path, serialized_credentials)?;
        let _ = self.load()?;
        Ok(())
    }

    fn has_change_notification(&self) -> bool {
        #[cfg(windows)]
        {
            self.reload_event.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn load_if_changed(&self) -> anyhow::Result<CredentialStorageUpdate> {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let mut last_stamp = self.last_stamp.lock().unwrap();
                if last_stamp.take().is_none() {
                    return Ok(CredentialStorageUpdate::Unchanged);
                }
                return Ok(CredentialStorageUpdate::Missing);
            }
            Err(error) => return Err(error.into()),
        };
        let stamp = FileStamp {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        };
        if stamp.modified.is_some() && *self.last_stamp.lock().unwrap() == Some(stamp.clone()) {
            return Ok(CredentialStorageUpdate::Unchanged);
        }
        let serialized = std::fs::read_to_string(&self.path)?;
        *self.last_stamp.lock().unwrap() = Some(stamp);
        tracing::info!(path = %self.path.display(), "reloaded credentials");
        Ok(CredentialStorageUpdate::Contents(serialized))
    }

    fn wait_for_change(&self) -> anyhow::Result<bool> {
        #[cfg(windows)]
        {
            let changed = self
                .reload_event
                .as_ref()
                .map_or(Ok(false), ReloadEvent::wait)?;
            if changed {
                *self.last_stamp.lock().unwrap() = None;
            }
            return Ok(changed);
        }
        #[cfg(not(windows))]
        {
            Ok(false)
        }
    }
}

pub(crate) fn runtime_credential_storage(
    path: Option<PathBuf>,
    reload_event: Option<String>,
) -> anyhow::Result<Option<Arc<dyn CredentialStorage>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    #[cfg(windows)]
    let reload_event = reload_event
        .map(|name| ReloadEvent::open(&name))
        .transpose()?;
    #[cfg(not(windows))]
    let _ = reload_event;
    Ok(Some(Arc::new(FileCredentialStorage {
        path,
        last_stamp: Mutex::new(None),
        #[cfg(windows)]
        reload_event,
    }) as Arc<dyn CredentialStorage>))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_storage_round_trips_serialized_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileCredentialStorage {
            path: directory.path().join("credentials.json"),
            last_stamp: Mutex::new(None),
            #[cfg(windows)]
            reload_event: None,
        };

        assert_eq!(storage.load().unwrap(), None);
        storage.store("{\"credential\":true}").unwrap();
        assert_eq!(
            storage.load().unwrap().as_deref(),
            Some("{\"credential\":true}")
        );
    }
}
