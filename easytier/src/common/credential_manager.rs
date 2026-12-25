use std::{io::ErrorKind, path::PathBuf, sync::Arc};

#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
#[cfg(windows)]
use windows::{
    Win32::{
        Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{
            EVENT_MODIFY_STATE, OpenEventW, ResetEvent, SYNCHRONIZATION_SYNCHRONIZE, SetEvent,
            WaitForSingleObject,
        },
    },
    core::HSTRING,
};

use easytier_core::peers::credential_manager::CredentialStorage;

struct FileCredentialStorage {
    path: PathBuf,
    #[cfg(windows)]
    reload_event: Option<ReloadEvent>,
}

#[cfg(windows)]
struct ReloadEvent {
    request: OwnedHandle,
    applied: OwnedHandle,
}

#[cfg(windows)]
impl ReloadEvent {
    fn open(name: &str) -> anyhow::Result<Self> {
        let name_wide = HSTRING::from(name);
        let applied_name = HSTRING::from(format!("{name}-applied"));
        // Each successful call returns a new handle owned by this instance.
        let request = unsafe {
            let handle = OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, &name_wide)?;
            OwnedHandle::from_raw_handle(handle.0)
        };
        // A replacement host can inspect the last successful application. The
        // host resets this event right before publishing a new file, and the
        // core clears it when a publication cannot be read or parsed.
        let applied = unsafe {
            let handle = OpenEventW(EVENT_MODIFY_STATE, false, &applied_name)?;
            OwnedHandle::from_raw_handle(handle.0)
        };
        Ok(Self { request, applied })
    }

    fn wait(&self) -> anyhow::Result<bool> {
        // Bound the lifetime of a blocking wait after its async owner shuts down.
        let handle = HANDLE(self.request.as_raw_handle());
        match unsafe { WaitForSingleObject(handle, 1_000) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(std::io::Error::last_os_error().into()),
        }
    }
}

impl CredentialStorage for FileCredentialStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        match std::fs::read_to_string(&self.path) {
            Ok(serialized) => Ok(Some(serialized)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
        // Publish the complete contents through a sibling temporary file. A
        // write that fails partway never leaves a truncated allowlist behind.
        let mut temporary = self.path.as_os_str().to_os_string();
        temporary.push(format!(".{}.tmp", std::process::id()));
        let temporary = PathBuf::from(temporary);
        std::fs::write(&temporary, serialized_credentials)?;
        if let Err(error) = std::fs::rename(&temporary, &self.path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error.into());
        }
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

    fn wait_for_change(&self) -> anyhow::Result<bool> {
        #[cfg(windows)]
        if let Some(event) = &self.reload_event {
            return event.wait();
        }
        Ok(false)
    }

    fn acknowledge_reload(&self) -> anyhow::Result<()> {
        #[cfg(windows)]
        if let Some(event) = &self.reload_event {
            unsafe { SetEvent(HANDLE(event.applied.as_raw_handle()))? };
        }
        Ok(())
    }

    fn retract_reload(&self) -> anyhow::Result<()> {
        #[cfg(windows)]
        if let Some(event) = &self.reload_event {
            unsafe { ResetEvent(HANDLE(event.applied.as_raw_handle()))? };
        }
        Ok(())
    }
}

pub(crate) fn runtime_credential_storage(
    path: Option<PathBuf>,
    reload_event: Option<String>,
) -> anyhow::Result<Option<Arc<dyn CredentialStorage>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    #[cfg(not(windows))]
    if reload_event.is_some() {
        anyhow::bail!("credential reload events are supported only on Windows");
    }
    #[cfg(not(windows))]
    let _ = reload_event;
    #[cfg(windows)]
    let reload_event = reload_event
        .map(|name| ReloadEvent::open(&name))
        .transpose()?;
    Ok(Some(Arc::new(FileCredentialStorage {
        path,
        #[cfg(windows)]
        reload_event,
    }) as Arc<dyn CredentialStorage>))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_requests_are_consumed_and_acknowledgements_survive_host_checks() {
        use windows::Win32::System::Threading::CreateEventW;

        let name = format!(r"Local\EasyTier-Reload-Test-{}", std::process::id());
        let request = unsafe {
            let handle = CreateEventW(None, false, false, &HSTRING::from(name.as_str())).unwrap();
            OwnedHandle::from_raw_handle(handle.0)
        };
        let applied = unsafe {
            let applied_name = HSTRING::from(format!("{name}-applied"));
            let handle = CreateEventW(None, true, false, &applied_name).unwrap();
            OwnedHandle::from_raw_handle(handle.0)
        };
        let storage = runtime_credential_storage(Some("credentials.json".into()), Some(name))
            .unwrap()
            .unwrap();
        let poll =
            |event: &OwnedHandle| unsafe { WaitForSingleObject(HANDLE(event.as_raw_handle()), 0) };
        assert!(storage.has_change_notification());
        unsafe { SetEvent(HANDLE(request.as_raw_handle())).unwrap() };
        assert!(storage.wait_for_change().unwrap());
        assert_eq!(poll(&request), WAIT_TIMEOUT);
        assert_eq!(poll(&applied), WAIT_TIMEOUT);
        storage.acknowledge_reload().unwrap();
        assert_eq!(poll(&applied), WAIT_OBJECT_0);
        assert_eq!(poll(&applied), WAIT_OBJECT_0);
        // A publication that cannot be applied withdraws the acknowledgement,
        // so the host's wait fails instead of trusting the previous contents.
        storage.retract_reload().unwrap();
        assert_eq!(poll(&applied), WAIT_TIMEOUT);
    }

    #[test]
    fn file_storage_round_trips_serialized_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileCredentialStorage {
            path: directory.path().join("credentials.json"),
            #[cfg(windows)]
            reload_event: None,
        };

        assert_eq!(storage.load().unwrap(), None);
        storage.store("{\"credential\":true}").unwrap();
        assert_eq!(
            storage.load().unwrap().as_deref(),
            Some("{\"credential\":true}")
        );
        // The temporary file is renamed into place, so nothing else remains.
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
