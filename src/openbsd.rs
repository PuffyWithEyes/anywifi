use std::{
    ffi::{CString, c_char, c_int},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
};

use crate::{Backend, Driver, Error, Network, Options, Profile, Result, hex, wait};

#[repr(C)]
#[derive(Clone, Default)]
struct Entry {
    length: u8,
    name: [u8; 32],
    secured: u8,
    signal: u8,
}

impl Entry {
    fn ssid(&self) -> Option<String> {
        let data = self.name.get(..usize::from(self.length))?;
        std::str::from_utf8(data)
            .ok()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }
}

unsafe extern "C" {
    fn anywifi_socket() -> c_int;
    fn anywifi_current(fd: c_int, name: *const c_char, out: *mut Entry) -> c_int;
    fn anywifi_list(
        fd: c_int,
        name: *const c_char,
        out: *mut Entry,
        count: usize,
        saved: c_int,
    ) -> c_int;
    fn anywifi_connect(
        fd: c_int,
        name: *const c_char,
        ssid: *const u8,
        len: usize,
        pass: *const c_char,
        passlen: usize,
    ) -> c_int;
}

struct OpenBsd {
    fd: OwnedFd,
    name: CString,
}

fn ifconfig(args: &[&str]) -> Result<String> {
    let output = Command::new("/sbin/ifconfig").args(args).output()?;
    if !output.status.success() {
        return Err(Error::Service(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| Error::InvalidResponse)
}

pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if !matches!(options.backend, Backend::Auto | Backend::OpenBsd) {
        return Err(Error::NoBackend);
    }
    let mut adapter = None;
    let interfaces = ifconfig(&["-a"])?;
    for name in interfaces
        .lines()
        .filter(|line| !line.starts_with(char::is_whitespace))
        .filter_map(|line| line.split_once(':').map(|p| p.0))
    {
        if options.interface.as_ref().is_some_and(|s| s != name) {
            continue;
        }
        let name = CString::new(name).map_err(|_| Error::InvalidInterface)?;
        let fd = unsafe { anywifi_socket() };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let device = OpenBsd {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            name,
        };
        match device.current() {
            Ok(Some(_)) => return Ok(Box::new(device)),
            Ok(None) if adapter.is_none() => adapter = Some(device),
            _ => {},
        }
    }
    Ok(Box::new(adapter.ok_or(Error::NoAdapter)?))
}

impl OpenBsd {
    fn name(&self) -> Result<&str> {
        self.name.to_str().map_err(|_| Error::InvalidInterface)
    }

    fn entries(&self, saved: bool) -> Result<Vec<Entry>> {
        let mut entries = vec![Entry::default(); 512];
        let count = unsafe {
            anywifi_list(
                self.fd.as_raw_fd(),
                self.name.as_ptr(),
                entries.as_mut_ptr(),
                entries.len(),
                saved.into(),
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error().into());
        }
        entries.truncate(count as usize);
        Ok(entries)
    }

    fn wait_for(&self, ssid: &str) -> Result<()> {
        wait(30, || Ok(self.current()?.as_deref() == Some(ssid)))
    }
}

impl Driver for OpenBsd {
    fn backend(&self) -> Backend {
        Backend::OpenBsd
    }

    fn scan(&self) -> Result<Vec<Network>> {
        Ok(self
            .entries(false)?
            .into_iter()
            .filter_map(|e| {
                Some(Network {
                    ssid: e.ssid()?,
                    secured: Some(e.secured != 0),
                    signal_percent: Some(e.signal),
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        let mut entry = Entry::default();
        match unsafe { anywifi_current(self.fd.as_raw_fd(), self.name.as_ptr(), &mut entry) } {
            -1 => Err(io::Error::last_os_error().into()),
            0 => Ok(None),
            _ => entry.ssid().map(Some).ok_or(Error::InvalidResponse),
        }
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let pass = password.unwrap_or_default();
        let rc = unsafe {
            anywifi_connect(
                self.fd.as_raw_fd(),
                self.name.as_ptr(),
                ssid.as_ptr(),
                ssid.len(),
                pass.as_ptr().cast(),
                pass.len(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }
        ifconfig(&[self.name()?, "up"])?;
        self.wait_for(ssid)
    }

    fn disconnect(&self) -> Result<()> {
        ifconfig(&[self.name()?, "down"])?;
        Ok(())
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        Ok(self
            .entries(true)?
            .iter()
            .filter_map(Entry::ssid)
            .map(|name| {
                Profile {
                    id: hex(&name),
                    name,
                    backend: self.backend(),
                }
            })
            .collect())
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        ifconfig(&[self.name()?, "nwid", &format!("0x{}", profile.id), "up"])?;
        self.wait_for(&profile.name)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        ifconfig(&[self.name()?, "-join", &format!("0x{}", profile.id)])?;
        Ok(())
    }
}
