use std::collections::HashMap;

use zbus::{
    blocking::Proxy,
    zvariant::{ObjectPath, OwnedObjectPath, Value},
};

use super::{Bus, Properties, string};
use crate::{Backend, Driver, Error, Network, Profile, Result, wait};

const ROOT: &str = "/org/freedesktop/NetworkManager";
const MANAGER: &str = "org.freedesktop.NetworkManager";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const WIFI: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const AP: &str = "org.freedesktop.NetworkManager.AccessPoint";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const SETTINGS: &str = "org.freedesktop.NetworkManager.Settings";
const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const WIRELESS: &str = "802-11-wireless";
const SECURITY: &str = "802-11-wireless-security";

struct NetworkManager {
    bus: Bus,
    device: OwnedObjectPath,
}

pub(super) fn open(bus: Bus, interface: Option<&str>) -> Result<Box<dyn Driver>> {
    let devices: Vec<OwnedObjectPath> = bus.proxy(ROOT, MANAGER)?.call("GetDevices", &())?;
    let mut selected = None;
    for path in devices {
        let device = bus.proxy(&path, DEVICE)?;
        if device.get_property::<u32>("DeviceType")? != 2
            || !device.get_property::<bool>("Managed")?
        {
            continue;
        }
        if let Some(name) = interface
            && device.get_property::<String>("Interface")? != name
        {
            continue;
        }
        let state = device.get_property::<u32>("State")?;
        drop(device);
        if state == 100 {
            selected = Some(path);
            break;
        }
        if selected.is_none() || state == 30 {
            selected = Some(path);
        }
    }
    Ok(Box::new(NetworkManager {
        bus,
        device: selected.ok_or(Error::NoAdapter)?,
    }))
}

impl NetworkManager {
    fn wifi(&self) -> Result<Proxy<'_>> {
        self.bus.proxy(&self.device, WIFI)
    }

    fn settings(&self) -> Result<Proxy<'_>> {
        self.bus
            .proxy("/org/freedesktop/NetworkManager/Settings", SETTINGS)
    }

    fn ssid(&self, path: &str) -> Result<String> {
        let bytes = self.bus.proxy(path, AP)?.get_property::<Vec<u8>>("Ssid")?;
        String::from_utf8(bytes).map_err(|_| Error::InvalidResponse)
    }

    fn activated(&self, path: &str) -> Result<()> {
        let active = self.bus.proxy(path, ACTIVE)?;
        wait(40, || {
            match active.get_property::<u32>("State")? {
                2 => Ok(true),
                3 | 4 => Err(Error::ConnectionFailed),
                _ => Ok(false),
            }
        })
    }

    fn path(&self, profile: &Profile) -> Result<OwnedObjectPath> {
        Ok(self
            .settings()?
            .call("GetConnectionByUuid", &(&profile.id,))?)
    }
}

impl Driver for NetworkManager {
    fn backend(&self) -> Backend {
        Backend::NetworkManager
    }

    fn scan(&self) -> Result<Vec<Network>> {
        let wifi = self.wifi()?;
        let before = wifi.get_property::<i64>("LastScan").ok();
        let options = Properties::new();
        match wifi.call::<_, _, ()>("RequestScan", &(options,)) {
            Ok(()) => {
                if let Some(before) = before {
                    wait(15, || Ok(wifi.get_property::<i64>("LastScan")? != before))?;
                } else {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
            },
            Err(zbus::Error::MethodError(name, _, _)) if name.ends_with(".NotAllowed") => {},
            Err(e) => return Err(e.into()),
        }
        let paths: Vec<OwnedObjectPath> = wifi.call("GetAccessPoints", &())?;
        let mut networks = Vec::new();
        for path in paths {
            let Ok(ssid) = self.ssid(&path) else { continue };
            let ap = self.bus.proxy(&path, AP)?;
            networks.push(Network {
                ssid,
                secured: Some(
                    ap.get_property::<u32>("Flags")? & 1 != 0
                        || ap.get_property::<u32>("WpaFlags")? != 0
                        || ap.get_property::<u32>("RsnFlags")? != 0,
                ),
                signal_percent: Some(ap.get_property("Strength")?),
            });
        }
        Ok(networks)
    }

    fn current(&self) -> Result<Option<String>> {
        if self
            .bus
            .proxy(&self.device, DEVICE)?
            .get_property::<u32>("State")?
            != 100
        {
            return Ok(None);
        }
        let path: OwnedObjectPath = self.wifi()?.get_property("ActiveAccessPoint")?;
        if path.as_str() == "/" {
            return Ok(None);
        }
        self.ssid(&path).map(Some)
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let mut settings = HashMap::from([
            (
                "connection",
                HashMap::from([("id", Value::from(ssid)), ("type", Value::from(WIRELESS))]),
            ),
            (
                WIRELESS,
                HashMap::from([("ssid", Value::from(ssid.as_bytes().to_vec()))]),
            ),
        ]);
        if let Some(pass) = password {
            settings.insert(
                SECURITY,
                HashMap::from([
                    ("key-mgmt", Value::from("wpa-psk")),
                    ("psk", Value::from(pass)),
                ]),
            );
        }
        let (created, active): (OwnedObjectPath, OwnedObjectPath) =
            self.bus.proxy(ROOT, MANAGER)?.call(
                "AddAndActivateConnection",
                &(settings, &self.device, ObjectPath::default()),
            )?;
        let result = self.activated(&active);
        if result.is_err() {
            let _ = self
                .bus
                .proxy(&created, CONNECTION)?
                .call::<_, _, ()>("Delete", &());
        }
        result
    }

    fn disconnect(&self) -> Result<()> {
        Ok(self
            .bus
            .proxy(&self.device, DEVICE)?
            .call("Disconnect", &())?)
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        let paths: Vec<OwnedObjectPath> = self.settings()?.call("ListConnections", &())?;
        let mut profiles = Vec::new();
        for path in paths {
            let settings: HashMap<String, Properties> = self
                .bus
                .proxy(&path, CONNECTION)?
                .call("GetSettings", &())?;
            if let Some(props) = settings.get("connection")
                && string(props, "type") == Some(WIRELESS)
                && let (Some(name), Some(id)) = (string(props, "id"), string(props, "uuid"))
            {
                profiles.push(Profile {
                    name: name.into(),
                    id: id.into(),
                    backend: self.backend(),
                });
            }
        }
        Ok(profiles)
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        let path = self.path(profile)?;
        let active: OwnedObjectPath = self.bus.proxy(ROOT, MANAGER)?.call(
            "ActivateConnection",
            &(path, &self.device, ObjectPath::default()),
        )?;
        self.activated(&active)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        Ok(self
            .bus
            .proxy(&self.path(profile)?, CONNECTION)?
            .call("Delete", &())?)
    }
}
