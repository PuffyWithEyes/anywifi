use std::process::Command;

use objc2::rc::{Retained, autoreleasepool};
use objc2_core_wlan::{CWInterface, CWSecurity, CWWiFiClient};
use objc2_foundation::NSString;

use crate::{Backend, Driver, Error, Network, Options, Profile, Result, signal, wait};

struct CoreWlan(String);

fn interface(name: Option<&str>) -> Result<Retained<CWInterface>> {
    let name = name.map(NSString::from_str);
    unsafe {
        let client = CWWiFiClient::sharedWiFiClient();
        match name {
            Some(name) => client.interfaceWithName(Some(&name)),
            None => client.interface(),
        }
        .ok_or(Error::NoAdapter)
    }
}

pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if !matches!(options.backend, Backend::Auto | Backend::CoreWlan) {
        return Err(Error::NoBackend);
    }
    let adapter = interface(options.interface.as_deref())?;
    let name = unsafe { adapter.interfaceName() }.ok_or(Error::NoAdapter)?;
    Ok(Box::new(CoreWlan(name.to_string())))
}

impl CoreWlan {
    fn setup(&self, action: &str, ssid: &str) -> Result<()> {
        let output = Command::new("/usr/sbin/networksetup")
            .args([action, &self.0, ssid])
            .output()?;
        if !output.status.success() || !output.stderr.is_empty() {
            return Err(Error::Service(format!(
                "networksetup failed to run {action}"
            )));
        }
        Ok(())
    }
}

impl Driver for CoreWlan {
    fn backend(&self) -> Backend {
        Backend::CoreWlan
    }

    fn scan(&self) -> Result<Vec<Network>> {
        autoreleasepool(|_| unsafe {
            let networks = interface(Some(&self.0))?
                .scanForNetworksWithSSID_error(None)
                .map_err(|e| Error::Service(e.to_string()))?;
            let visible: Vec<_> = networks
                .iter()
                .filter_map(|n| {
                    Some(Network {
                        ssid: n.ssid()?.to_string(),
                        secured: Some(!n.supportsSecurity(CWSecurity::None)),
                        signal_percent: Some(signal(n.rssiValue() as i32)),
                    })
                })
                .collect();
            if visible.is_empty() && !networks.is_empty() {
                return Err(Error::PermissionDenied);
            }
            Ok(visible)
        })
    }

    fn current(&self) -> Result<Option<String>> {
        let adapter = interface(Some(&self.0))?;
        let ssid = unsafe { adapter.ssid() };
        if ssid.is_none() && unsafe { adapter.rssiValue() } < 0 {
            return Err(Error::PermissionDenied);
        }
        Ok(ssid.map(|s| s.to_string()))
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        autoreleasepool(|_| unsafe {
            let adapter = interface(Some(&self.0))?;
            let networks = adapter
                .scanForNetworksWithName_error(Some(&NSString::from_str(ssid)))
                .map_err(|e| Error::Service(e.to_string()))?;
            let ap = networks
                .iter()
                .filter(|n| {
                    n.ssid().is_some_and(|s| s.to_string() == ssid)
                        && if password.is_some() {
                            n.supportsSecurity(CWSecurity::Personal)
                        } else {
                            n.supportsSecurity(CWSecurity::None)
                        }
                })
                .max_by_key(|n| n.rssiValue())
                .ok_or(Error::NetworkNotFound)?;
            let pass = password.map(NSString::from_str);
            adapter
                .associateToNetwork_password_error(&ap, pass.as_deref())
                .map_err(|_| Error::ConnectionFailed)
        })
    }

    fn disconnect(&self) -> Result<()> {
        unsafe { interface(Some(&self.0))?.disassociate() };
        Ok(())
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        autoreleasepool(|_| unsafe {
            let config = interface(Some(&self.0))?
                .configuration()
                .ok_or(Error::PermissionDenied)?;
            let profiles = config.networkProfiles();
            Ok((0..profiles.count())
                .filter_map(|i| {
                    let name = profiles.objectAtIndex(i).ssid()?.to_string();
                    Some(Profile {
                        id: name.clone(),
                        name,
                        backend: self.backend(),
                    })
                })
                .collect())
        })
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.setup("-setairportnetwork", &profile.name)?;
        wait(30, || Ok(self.current()?.as_ref() == Some(&profile.name)))
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        self.setup("-removepreferredwirelessnetwork", &profile.name)?;
        if self.profiles()?.contains(profile) {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
}
