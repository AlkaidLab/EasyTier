use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use anyhow::{Context, ensure};
use tempfile::NamedTempFile;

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
        // Poll without blocking the async maintenance task. The caller backs
        // off between polls, so stopping the task cannot leave an OS wait
        // running after the task has been aborted.
        let handle = HANDLE(self.request.as_raw_handle());
        match unsafe { WaitForSingleObject(handle, 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(std::io::Error::last_os_error().into()),
        }
    }
}

// Reads may follow a host-managed link. Renaming onto it would detach the
// configured path from its target, including when the link is dangling.
fn credential_destination(path: &Path) -> anyhow::Result<Option<fs::Metadata>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        !metadata.is_symlink(),
        "cannot save through a credential file symlink. Configure its target directly"
    );
    ensure!(
        metadata.is_file(),
        "credential destination must be a regular file"
    );
    Ok(Some(metadata))
}

fn credential_tempfile(
    directory: &Path,
    existing: Option<&fs::Metadata>,
) -> anyhow::Result<NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".credentials-").rand_bytes(16);
    #[cfg(unix)]
    {
        // Open with at most owner read/write, even if the old file was public.
        let mode = existing.map_or(0o600, |metadata| metadata.mode() & 0o600);
        let temporary = builder
            .permissions(fs::Permissions::from_mode(mode))
            .tempfile_in(directory)?;
        let created = temporary.as_file().metadata()?;
        ensure!(
            created.mode() & 0o777 & !mode == 0,
            "filesystem did not enforce private credential file permissions"
        );
        ensure!(
            existing.is_none_or(|file| file.uid() == created.uid()),
            "refusing to change the owner of the credential file"
        );
        Ok(temporary)
    }
    #[cfg(windows)]
    {
        windows_file::create(&builder, directory, existing)
    }
    #[cfg(not(any(unix, windows)))]
    {
        anyhow::bail!("secure credential file creation is unsupported on this platform")
    }
}

#[cfg(windows)]
mod windows_file {
    use std::{
        fs::{File, Metadata},
        io,
        os::windows::{
            fs::MetadataExt,
            io::{AsRawHandle, FromRawHandle},
        },
        path::Path,
    };

    use anyhow::ensure;
    use tempfile::{Builder, NamedTempFile};
    use windows::{
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, WIN32_ERROR},
            Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
                    SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
                },
                DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
                PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{
                CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_NORMAL,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_SHARE_DELETE,
                FileDispositionInfo, GetVolumeInformationByHandleW, SetFileInformationByHandle,
                WRITE_DAC, WRITE_OWNER,
            },
            System::SystemServices::FILE_PERSISTENT_ACLS,
        },
        core::{HSTRING, Owned, w},
    };

    pub(super) fn create(
        builder: &Builder<'_, '_>,
        directory: &Path,
        existing: Option<&Metadata>,
    ) -> anyhow::Result<NamedTempFile> {
        // Protect the DACL from inheritance and grant only the file owner access.
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let _security = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;FA;;;OW)"),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?;
            // The descriptor is LocalAlloc-owned and must outlive CreateFileW.
            Owned::new(HLOCAL(descriptor.0))
        };
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            ..Default::default()
        };
        let encrypted =
            existing.is_some_and(|file| file.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED.0 != 0);
        let flags = if encrypted {
            FILE_ATTRIBUTE_ENCRYPTED
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
        let temporary = builder.make_in(directory, |path| {
            // FILE_SHARE_DELETE lets the guard clean up even on a failed write.
            let handle = unsafe {
                CreateFileW(
                    &HSTRING::from(path),
                    GENERIC_READ.0 | GENERIC_WRITE.0 | WRITE_DAC.0 | WRITE_OWNER.0 | DELETE.0,
                    FILE_SHARE_DELETE,
                    Some(&attributes),
                    CREATE_NEW,
                    flags,
                    None,
                )
            }
            .map_err(|error| {
                // tempfile retries collisions using the native AlreadyExists code.
                match WIN32_ERROR::from_error(&error) {
                    Some(code) => io::Error::from_raw_os_error(code.0 as i32),
                    None => io::Error::other(error),
                }
            })?;
            // CreateFileW returned a new handle owned by this File.
            Ok(unsafe { File::from_raw_handle(handle.0) })
        })?;
        let mut volume_flags = 0;
        unsafe {
            GetVolumeInformationByHandleW(
                HANDLE(temporary.as_file().as_raw_handle()),
                None,
                None,
                None,
                Some(&mut volume_flags),
                None,
            )?;
        }
        ensure!(
            volume_flags & FILE_PERSISTENT_ACLS != 0,
            "credential volume does not support persistent ACLs"
        );
        ensure!(
            !encrypted
                || temporary.as_file().metadata()?.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED.0
                    != 0,
            "cannot preserve credential file encryption"
        );
        Ok(temporary)
    }

    pub(super) fn discard(file: &File) {
        // The copied DACL may deny a new DELETE open. Use the access granted
        // during creation, with the TempPath guard as a fallback.
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        unsafe {
            let _ = SetFileInformationByHandle(
                HANDLE(file.as_raw_handle()),
                FileDispositionInfo,
                std::ptr::from_ref(&disposition).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
        }
    }

    pub(super) fn preserve_security(
        temporary: &File,
        path: &Path,
        current: &Metadata,
        original: &Metadata,
    ) -> anyhow::Result<()> {
        ensure!(
            current.creation_time() == original.creation_time()
                && current.file_attributes() == original.file_attributes()
                && current.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
                && !current.permissions().readonly(),
            "credential file changed during save or cannot be replaced safely"
        );
        // Copy the owner and effective DACL before the single rename. Protect the
        // copied ACL so the parent cannot add grants during the copy.
        let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut owner = PSID::default();
        let mut dacl = std::ptr::null_mut();
        unsafe {
            GetNamedSecurityInfoW(
                &HSTRING::from(path),
                SE_FILE_OBJECT,
                information,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                &mut descriptor,
            )
            .ok()?;
            // The owner and DACL point into this single LocalAlloc allocation.
            let _security = Owned::new(HLOCAL(descriptor.0));
            // A null DACL grants everyone access. Keep the private DACL instead.
            if !dacl.is_null() {
                SetSecurityInfo(
                    HANDLE(temporary.as_raw_handle()),
                    SE_FILE_OBJECT,
                    information | PROTECTED_DACL_SECURITY_INFORMATION,
                    Some(owner),
                    None,
                    Some(dacl),
                    None,
                )
                .ok()?;
            }
        }
        Ok(())
    }
}

fn publish_credentials(
    temporary: NamedTempFile,
    path: &Path,
    existing: Option<&fs::Metadata>,
    expected_contents: Option<Option<&str>>,
) -> anyhow::Result<()> {
    if let Some(expected) = expected_contents {
        let current = match fs::read_to_string(path) {
            Ok(contents) => Some(contents),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            current.as_deref() == expected,
            "credential file changed since it was loaded"
        );
    }
    if let Some(original) = existing {
        let current =
            credential_destination(path)?.context("credential file disappeared during save")?;
        #[cfg(unix)]
        ensure!(
            current.dev() == original.dev()
                && current.ino() == original.ino()
                && current.mode() == original.mode()
                && current.uid() == original.uid(),
            "credential file or permissions changed during save"
        );
        #[cfg(windows)]
        windows_file::preserve_security(temporary.as_file(), path, &current, original)?;
        if let Err(error) = temporary.persist(path) {
            #[cfg(windows)]
            windows_file::discard(error.file.as_file());
            return Err(error.error.into());
        }
    } else {
        // A file or link created since the initial lookup must win this race.
        temporary
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
    }
    Ok(())
}

fn store_credentials(
    path: &Path,
    serialized_credentials: &str,
    expected_contents: Option<Option<&str>>,
) -> anyhow::Result<()> {
    let path = std::path::absolute(path)?;
    let directory = path
        .parent()
        .context("credential file has no parent directory")?;
    let existing = credential_destination(&path)?;
    let mut temporary = credential_tempfile(directory, existing.as_ref())?;
    temporary.write_all(serialized_credentials.as_bytes())?;
    temporary.as_file().sync_all()?;
    publish_credentials(temporary, &path, existing.as_ref(), expected_contents)
}

impl CredentialStorage for FileCredentialStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        match fs::read_to_string(&self.path) {
            Ok(serialized) => Ok(Some(serialized)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
        store_credentials(&self.path, serialized_credentials, None)
    }

    fn store_if_unchanged(
        &self,
        expected_contents: Option<&str>,
        serialized_credentials: &str,
    ) -> anyhow::Result<()> {
        store_credentials(&self.path, serialized_credentials, Some(expected_contents))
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

    fn file_storage(directory: &Path) -> FileCredentialStorage {
        FileCredentialStorage {
            path: directory.join("credentials.json"),
            #[cfg(windows)]
            reload_event: None,
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_tempfile_is_owner_only_and_replacement_keeps_custom_acl() {
        use windows::{
            Win32::{
                Foundation::HLOCAL,
                Security::{
                    Authorization::{
                        ConvertSecurityDescriptorToStringSecurityDescriptorW,
                        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                        SDDL_REVISION_1, SE_FILE_OBJECT,
                    },
                    DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SetKernelObjectSecurity,
                },
            },
            core::{Owned, PWSTR, w},
        };

        fn protected_dacl(file: &fs::File) -> String {
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            let mut text = PWSTR::null();
            // Both security APIs return LocalAlloc buffers.
            unsafe {
                GetSecurityInfo(
                    HANDLE(file.as_raw_handle()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    None,
                    None,
                    Some(&mut descriptor),
                )
                .ok()
                .unwrap();
                let _descriptor = Owned::new(HLOCAL(descriptor.0));
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut text,
                    None,
                )
                .unwrap();
                let _text = Owned::new(HLOCAL(text.0.cast()));
                let acl = text.to_string().unwrap();
                assert!(acl.starts_with("D:P"));
                acl[acl.find('(').unwrap()..].to_owned()
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        let temporary = credential_tempfile(directory.path(), None).unwrap();
        assert_eq!(protected_dacl(temporary.as_file()), "(A;;FA;;;OW)");
        // Add a distinct read grant for LocalSystem to detect a lost DACL.
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;FA;;;OW)(A;;FR;;;SY)"),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .unwrap();
            let _descriptor = Owned::new(HLOCAL(descriptor.0));
            SetKernelObjectSecurity(
                HANDLE(temporary.as_raw_handle()),
                DACL_SECURITY_INFORMATION,
                descriptor,
            )
            .unwrap();
        }
        let expected = protected_dacl(temporary.as_file());
        publish_credentials(temporary, &storage.path, None, None).unwrap();
        storage.store("new").unwrap();
        assert_eq!(
            protected_dacl(&fs::File::open(&storage.path).unwrap()),
            expected
        );
    }

    #[cfg(windows)]
    #[test]
    fn blocked_replacement_preserves_the_original_and_removes_the_temporary() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        storage.store("original").unwrap();
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&storage.path)
            .unwrap();
        assert!(storage.store("replacement").is_err());
        drop(reader);
        assert_eq!(storage.load().unwrap().as_deref(), Some("original"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn concurrent_creation_wins_and_failed_publication_cleans_up() {
        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        let mut temporary = credential_tempfile(directory.path(), None).unwrap();
        temporary.write_all(b"pending").unwrap();
        fs::write(&storage.path, "other writer").unwrap();

        assert!(publish_credentials(temporary, &storage.path, None, None).is_err());
        assert_eq!(storage.load().unwrap().as_deref(), Some("other writer"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn unix_credentials_are_private_from_creation_and_preserve_stricter_modes() {
        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o777;
        let temporary = credential_tempfile(directory.path(), None).unwrap();
        assert_eq!(mode(temporary.path()), 0o600);
        drop(temporary);

        storage.store("first").unwrap();
        assert_eq!(mode(&storage.path), 0o600);
        for (original, expected) in [(0o644, 0o600), (0o400, 0o400)] {
            fs::set_permissions(&storage.path, fs::Permissions::from_mode(original)).unwrap();
            let metadata = fs::metadata(&storage.path).unwrap();
            let temporary = credential_tempfile(directory.path(), Some(&metadata)).unwrap();
            assert_eq!(mode(temporary.path()), expected);
            drop(temporary);
            storage.store("replacement").unwrap();
            assert_eq!(mode(&storage.path), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_ignores_a_symlink_at_the_old_pid_based_temporary_path() {
        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        let sibling = directory
            .path()
            .join(format!("credentials.json.{}.tmp", std::process::id()));
        let other = directory.path().join("other");
        fs::write(&other, "untouched").unwrap();
        std::os::unix::fs::symlink(&other, &sibling).unwrap();

        storage.store("new").unwrap();
        assert_eq!(storage.load().unwrap().as_deref(), Some("new"));
        assert_eq!(fs::read_link(sibling).unwrap(), other);
        assert_eq!(fs::read_to_string(other).unwrap(), "untouched");
    }

    #[cfg(unix)]
    #[test]
    fn publication_rechecks_a_destination_changed_to_a_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        storage.store("original").unwrap();
        let existing = credential_destination(&storage.path).unwrap();
        let temporary = credential_tempfile(directory.path(), existing.as_ref()).unwrap();
        let target = directory.path().join("target");
        fs::rename(&storage.path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &storage.path).unwrap();

        let error =
            publish_credentials(temporary, &storage.path, existing.as_ref(), None).unwrap_err();
        assert!(error.to_string().contains("symlink"));
        assert_eq!(fs::read_link(&storage.path).unwrap(), target);
        assert_eq!(storage.load().unwrap().as_deref(), Some("original"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn save_rejects_live_and_dangling_credential_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());
        let target = directory.path().join("target");
        fs::write(&target, "original").unwrap();
        std::os::unix::fs::symlink("target", &storage.path).unwrap();

        assert_eq!(storage.load().unwrap().as_deref(), Some("original"));
        let error = storage.store("new").unwrap_err();
        assert!(error.to_string().contains("symlink"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
        fs::remove_file(&target).unwrap();
        let error = storage.store("new").unwrap_err();
        assert!(error.to_string().contains("symlink"));
        assert_eq!(fs::read_link(&storage.path).unwrap(), Path::new("target"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn file_storage_round_trips_serialized_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let storage = file_storage(directory.path());

        assert_eq!(storage.load().unwrap(), None);
        storage.store("{\"credential\":true}").unwrap();
        assert_eq!(
            storage.load().unwrap().as_deref(),
            Some("{\"credential\":true}")
        );
        storage.store("{}").unwrap();
        assert_eq!(storage.load().unwrap().as_deref(), Some("{}"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
