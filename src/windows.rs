use std::{
    io,
    ptr::{addr_of, null, null_mut},
    slice, thread,
    time::Duration,
};

use windows_sys::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, ERROR_INVALID_STATE, ERROR_SERVICE_NOT_ACTIVE, HANDLE},
        NetworkManagement::WiFi::*,
    },
    core::GUID,
};

use crate::{Backend, Driver, Error, Network, Options, Profile, Result, hex, wait};

struct Handle(HANDLE);

unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { WlanCloseHandle(self.0, null()) };
    }
}

struct Memory<Data>(*mut Data);

impl<Data> Drop for Memory<Data> {
    fn drop(&mut self) {
        unsafe { WlanFreeMemory(self.0.cast()) };
    }
}

impl<Data> Memory<Data> {
    fn get<F>(call: F) -> Result<Self>
    where
        F: FnOnce(*mut *mut Data) -> u32,
    {
        let mut data = null_mut();
        check(call(&mut data))?;
        if data.is_null() {
            return Err(Error::InvalidResponse);
        }
        Ok(Self(data))
    }

    /// The pointer and count must describe the trailing array in this WLAN
    /// allocation.
    unsafe fn items<Item>(&self, data: *const [Item; 1], count: u32) -> &[Item] {
        unsafe { slice::from_raw_parts(data.cast(), count as usize) }
    }
}

struct Windows {
    handle: Handle,
    guid: GUID,
}

fn check(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        ERROR_SERVICE_NOT_ACTIVE => Err(Error::NoBackend),
        code => Err(io::Error::from_raw_os_error(code as i32).into()),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn name(chars: &[u16]) -> String {
    let len = chars.iter().position(|c| *c == 0).unwrap_or(chars.len());
    String::from_utf16_lossy(&chars[..len])
}

fn ssid(data: &DOT11_SSID) -> Result<String> {
    let bytes = data
        .ucSSID
        .get(..data.uSSIDLength as usize)
        .ok_or(Error::InvalidResponse)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidResponse)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml(ssid: &str, password: Option<&str>) -> String {
    let name = escape(ssid);
    let bytes = hex(ssid);
    let (auth, cipher, key) = match password {
        Some(pass) => {
            (
                "WPA2PSK",
                "AES",
                format!(
                    "<sharedKey><keyType>passPhrase</keyType><protected>false</\
                     protected><keyMaterial>{}</keyMaterial></sharedKey>",
                    escape(pass)
                ),
            )
        },
        None => ("open", "none", String::new()),
    };
    format!(
        r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
<name>{name}</name><SSIDConfig><SSID><hex>{bytes}</hex><name>{name}</name></SSID></SSIDConfig>
<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>
<MSM><security><authEncryption><authentication>{auth}</authentication>
<encryption>{cipher}</encryption><useOneX>false</useOneX></authEncryption>{key}</security></MSM>
</WLANProfile>"#
    )
}

pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if !matches!(options.backend, Backend::Auto | Backend::Windows) {
        return Err(Error::NoBackend);
    }
    let mut raw = null_mut();
    let mut version = 0;
    check(unsafe { WlanOpenHandle(2, null(), &mut version, &mut raw) })?;
    let handle = Handle(raw);
    let list = Memory::get(|out| unsafe { WlanEnumInterfaces(handle.0, null(), out) })?;
    let interfaces =
        unsafe { list.items(addr_of!((*list.0).InterfaceInfo), (*list.0).dwNumberOfItems) };
    let adapter = interfaces
        .iter()
        .filter(|info| {
            options
                .interface
                .as_ref()
                .is_none_or(|s| name(&info.strInterfaceDescription) == *s)
        })
        .max_by_key(|i| {
            (
                i.isState == wlan_interface_state_connected,
                i.isState != wlan_interface_state_not_ready,
            )
        })
        .ok_or(Error::NoAdapter)?;
    Ok(Box::new(Windows {
        handle,
        guid: adapter.InterfaceGuid,
    }))
}

impl Windows {
    fn connection(&self) -> Result<Option<WLAN_CONNECTION_ATTRIBUTES>> {
        let mut size = 0;
        let mut data = null_mut();
        let code = unsafe {
            WlanQueryInterface(
                self.handle.0,
                &self.guid,
                wlan_intf_opcode_current_connection,
                null(),
                &mut size,
                &mut data,
                null_mut(),
            )
        };
        if code == ERROR_INVALID_STATE {
            return Ok(None);
        }
        check(code)?;
        if data.is_null() {
            return Err(Error::InvalidResponse);
        }
        let memory = Memory(data.cast::<WLAN_CONNECTION_ATTRIBUTES>());
        if (size as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            return Err(Error::InvalidResponse);
        }
        let attributes = unsafe { *memory.0 };
        Ok((attributes.isState == wlan_interface_state_connected).then_some(attributes))
    }

    fn join(&self, profile: &str, mode: WLAN_CONNECTION_MODE) -> Result<()> {
        let profile = wide(profile);
        let params = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: mode,
            strProfile: profile.as_ptr(),
            dot11BssType: dot11_BSS_type_infrastructure,
            ..Default::default()
        };
        check(unsafe { WlanConnect(self.handle.0, &self.guid, &params, null()) })
    }
}

impl Driver for Windows {
    fn backend(&self) -> Backend {
        Backend::Windows
    }

    fn scan(&self) -> Result<Vec<Network>> {
        check(unsafe { WlanScan(self.handle.0, &self.guid, null(), null(), null()) })?;
        thread::sleep(Duration::from_secs(4));
        let list = Memory::get(|out| unsafe {
            WlanGetAvailableNetworkList(self.handle.0, &self.guid, 0, null(), out)
        })?;
        let networks =
            unsafe { list.items(addr_of!((*list.0).Network), (*list.0).dwNumberOfItems) };
        Ok(networks
            .iter()
            .filter(|n| n.uNumberOfBssids > 0)
            .filter_map(|n| {
                Some(Network {
                    ssid: ssid(&n.dot11Ssid).ok()?,
                    secured: Some(n.bSecurityEnabled != 0),
                    signal_percent: Some(n.wlanSignalQuality.min(100) as u8),
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        self.connection()?
            .map(|c| ssid(&c.wlanAssociationAttributes.dot11Ssid))
            .transpose()
    }

    fn connect(&self, network: &str, password: Option<&str>) -> Result<()> {
        self.join(
            &xml(network, password),
            wlan_connection_mode_temporary_profile,
        )?;
        wait(30, || {
            Ok(self.connection()?.is_some_and(|c| {
                c.wlanConnectionMode == wlan_connection_mode_temporary_profile
                    && ssid(&c.wlanAssociationAttributes.dot11Ssid).as_deref().ok() == Some(network)
            }))
        })?;
        let code = unsafe {
            WlanSaveTemporaryProfile(
                self.handle.0,
                &self.guid,
                wide(network).as_ptr(),
                null(),
                WLAN_PROFILE_USER,
                0,
                null(),
            )
        };
        if code == ERROR_ALREADY_EXISTS {
            return Ok(());
        }
        check(code)
    }

    fn disconnect(&self) -> Result<()> {
        check(unsafe { WlanDisconnect(self.handle.0, &self.guid, null()) })?;
        wait(10, || Ok(self.connection()?.is_none()))
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        let list = Memory::get(|out| unsafe {
            WlanGetProfileList(self.handle.0, &self.guid, null(), out)
        })?;
        let profiles =
            unsafe { list.items(addr_of!((*list.0).ProfileInfo), (*list.0).dwNumberOfItems) };
        Ok(profiles
            .iter()
            .map(|p| {
                let name = name(&p.strProfileName);
                Profile {
                    id: name.clone(),
                    name,
                    backend: self.backend(),
                }
            })
            .collect())
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.join(&profile.id, wlan_connection_mode_profile)?;
        wait(30, || {
            Ok(self
                .connection()?
                .is_some_and(|c| name(&c.strProfileName) == profile.id))
        })
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        check(unsafe {
            WlanDeleteProfile(
                self.handle.0,
                &self.guid,
                wide(&profile.id).as_ptr(),
                null(),
            )
        })
    }
}
