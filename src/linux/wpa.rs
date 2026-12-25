use std::collections::HashMap;

use zbus::{
    blocking::Proxy,
    zvariant::{ObjectPath, OwnedObjectPath, Value},
};

use super::{Bus, Properties, string};
use crate::{Backend, Driver, Error, Network, Profile, Result, signal, wait};

const ROOT: &str = "/fi/w1/wpa_supplicant1";
const SERVICE: &str = "fi.w1.wpa_supplicant1";
const INTERFACE: &str = "fi.w1.wpa_supplicant1.Interface";
const NETWORK: &str = "fi.w1.wpa_supplicant1.Network";
const BSS: &str = "fi.w1.wpa_supplicant1.BSS";

struct Supplicant {
    bus: Bus,
    device: OwnedObjectPath,
}

pub(super) fn open(bus: Bus, interface: Option<&str>) -> Result<Box<dyn Driver>> {
    let devices: Vec<OwnedObjectPath> = bus.proxy(ROOT, SERVICE)?.get_property("Interfaces")?;
    let mut selected = None;
    for path in devices {
        let proxy = bus.proxy(&path, INTERFACE)?;
        let name: String = proxy.get_property("Ifname")?;
        if interface.is_some_and(|s| s != name) || name.starts_with("p2p-") {
            continue;
        }
        let connected = proxy.get_property::<String>("State")? == "completed";
        drop(proxy);
        selected = Some(path);
        if connected {
            break;
        }
    }
    Ok(Box::new(Supplicant {
        bus,
        device: selected.ok_or(Error::NoAdapter)?,
    }))
}

fn profile_name(text: &str) -> Option<String> {
    if let Some(inner) = text.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner.into());
    }
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    let bytes = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    String::from_utf8(bytes).ok()
}

impl Supplicant {
    fn adapter(&self) -> Result<Proxy<'_>> {
        self.bus.proxy(&self.device, INTERFACE)
    }

    fn networks(&self) -> Result<Vec<OwnedObjectPath>> {
        Ok(self.adapter()?.get_property("Networks")?)
    }

    fn select(&self, path: &ObjectPath<'_>) -> Result<()> {
        let adapter = self.adapter()?;
        let mut enabled = Vec::new();
        for other in self.networks()? {
            if other.as_str() != path.as_str()
                && self
                    .bus
                    .proxy(&other, NETWORK)?
                    .get_property::<bool>("Enabled")?
            {
                enabled.push(other);
            }
        }
        adapter.call::<_, _, ()>("SelectNetwork", &(path,))?;
        let result = wait(30, || {
            Ok(adapter.get_property::<String>("State")? == "completed"
                && adapter
                    .get_property::<OwnedObjectPath>("CurrentNetwork")?
                    .as_str()
                    == path.as_str())
        });
        let mut restored = Ok(());
        for other in enabled {
            if let Err(e) = self
                .bus
                .proxy(&other, NETWORK)?
                .set_property("Enabled", true)
            {
                restored = Err(Error::from(zbus::Error::from(e)));
            }
        }
        result.and(restored)
    }

    fn remove(&self, path: &ObjectPath<'_>) -> Result<()> {
        Ok(self.adapter()?.call("RemoveNetwork", &(path,))?)
    }
}

impl Driver for Supplicant {
    fn backend(&self) -> Backend {
        Backend::WpaSupplicantDbus
    }

    fn scan(&self) -> Result<Vec<Network>> {
        let adapter = self.adapter()?;
        if !adapter.get_property::<bool>("Scanning")? {
            let args = HashMap::from([("Type", Value::from("active"))]);
            adapter.call::<_, _, ()>("Scan", &(args,))?;
        }
        wait(15, || Ok(!adapter.get_property::<bool>("Scanning")?))?;
        let paths: Vec<OwnedObjectPath> = adapter.get_property("BSSs")?;
        let mut networks = Vec::new();
        for path in paths {
            let ap = self.bus.proxy(&path, BSS)?;
            if let Ok(ssid) = String::from_utf8(ap.get_property("SSID")?) {
                networks.push(Network {
                    ssid,
                    secured: Some(ap.get_property("Privacy")?),
                    signal_percent: Some(signal(i32::from(ap.get_property::<i16>("Signal")?))),
                });
            }
        }
        Ok(networks)
    }

    fn current(&self) -> Result<Option<String>> {
        let adapter = self.adapter()?;
        if adapter.get_property::<String>("State")? != "completed" {
            return Ok(None);
        }
        let ap: OwnedObjectPath = adapter.get_property("CurrentBSS")?;
        let bytes = self.bus.proxy(&ap, BSS)?.get_property("SSID")?;
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| Error::InvalidResponse)
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let mut args = HashMap::from([("ssid", Value::from(ssid.as_bytes().to_vec()))]);
        if let Some(pass) = password {
            args.insert("key_mgmt", Value::from("WPA-PSK"));
            args.insert("psk", Value::from(pass));
        } else {
            args.insert("key_mgmt", Value::from("NONE"));
        }
        let path: OwnedObjectPath = self.adapter()?.call("AddNetwork", &(args,))?;
        let result = self.select(&path);
        if result.is_err() {
            let _ = self.remove(&path);
        }
        result
    }

    fn disconnect(&self) -> Result<()> {
        Ok(self.adapter()?.call("Disconnect", &())?)
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        let mut profiles = Vec::new();
        for path in self.networks()? {
            let props: Properties = self.bus.proxy(&path, NETWORK)?.get_property("Properties")?;
            if let Some(name) = string(&props, "ssid").and_then(profile_name) {
                profiles.push(Profile {
                    id: path.to_string(),
                    name,
                    backend: self.backend(),
                });
            }
        }
        Ok(profiles)
    }

    fn save_profiles(&self) -> Result<()> {
        Ok(self.adapter()?.call("SaveConfig", &())?)
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.select(&ObjectPath::try_from(profile.id.as_str()).map_err(|_| Error::ProfileNotFound)?)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        self.remove(&ObjectPath::try_from(profile.id.as_str()).map_err(|_| Error::ProfileNotFound)?)
    }
}
