use zbus::{
    blocking::Proxy,
    fdo::ManagedObjects,
    message::Header,
    zvariant::{ObjectPath, OwnedObjectPath},
};

use super::{Bus, Secret, flag, string};
use crate::{Backend, Driver, Error, Network, Profile, Result, signal, wait};

const STATION: &str = "net.connman.iwd.Station";
const DEVICE: &str = "net.connman.iwd.Device";
const NETWORK: &str = "net.connman.iwd.Network";
const KNOWN: &str = "net.connman.iwd.KnownNetwork";

struct Iwd {
    bus: Bus,
    device: OwnedObjectPath,
}

struct Agent(Secret);

#[zbus::interface(name = "net.connman.iwd.Agent")]
impl Agent {
    fn request_passphrase(
        &self,
        network: ObjectPath<'_>,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        self.0.password(&header, &network)
    }

    fn release(&self) {}

    fn cancel(&self, _reason: &str) {}
}

fn objects(bus: &Bus) -> Result<ManagedObjects> {
    Ok(bus
        .proxy("/", "org.freedesktop.DBus.ObjectManager")?
        .call("GetManagedObjects", &())?)
}

pub(super) fn open(bus: Bus, interface: Option<&str>) -> Result<Box<dyn Driver>> {
    let device = objects(&bus)?
        .into_iter()
        .filter_map(|(path, interfaces)| {
            let device = interfaces.get(DEVICE)?;
            let station = interfaces.get(STATION)?;
            if interface.is_some() && string(device, "Name") != interface {
                return None;
            }
            let active = matches!(string(station, "State"), Some("connected" | "roaming"));
            Some((active, flag(device, "Powered"), path))
        })
        .max_by_key(|(active, powered, _)| (*active, *powered))
        .ok_or(Error::NoAdapter)?
        .2;
    Ok(Box::new(Iwd { bus, device }))
}

impl Iwd {
    fn station(&self) -> Result<Proxy<'_>> {
        self.bus.proxy(&self.device, STATION)
    }

    fn refresh(&self) -> Result<()> {
        let station = self.station()?;
        if !station.get_property::<bool>("Scanning")? {
            match station.call::<_, _, ()>("Scan", &()) {
                Err(zbus::Error::MethodError(name, _, _)) if name.ends_with(".Busy") => {},
                result => result?,
            }
        }
        wait(15, || Ok(!station.get_property::<bool>("Scanning")?))
    }

    fn networks(&self) -> Result<Vec<(OwnedObjectPath, i16)>> {
        Ok(self.station()?.call("GetOrderedNetworks", &())?)
    }

    fn find(&self, ssid: &str, kind: Option<&str>, known: Option<&str>) -> Result<OwnedObjectPath> {
        for retry in [false, true] {
            if retry {
                self.refresh()?;
            }
            for (path, _) in self.networks()? {
                let net = self.bus.proxy(&path, NETWORK)?;
                if net.get_property::<String>("Name")? != ssid {
                    continue;
                }
                if let Some(kind) = kind
                    && net.get_property::<String>("Type")? != kind
                {
                    continue;
                }
                if let Some(id) = known
                    && net
                        .get_property::<OwnedObjectPath>("KnownNetwork")
                        .ok()
                        .as_deref()
                        .map(|p| p.as_str())
                        != Some(id)
                {
                    continue;
                }
                drop(net);
                return Ok(path);
            }
        }
        Err(Error::NetworkNotFound)
    }

    fn join(&self, path: &OwnedObjectPath) -> Result<()> {
        self.bus
            .proxy(path, NETWORK)?
            .call::<_, _, ()>("Connect", &())?;
        wait(30, || {
            Ok(matches!(
                self.station()?.get_property::<String>("State")?.as_str(),
                "connected" | "roaming"
            ) && self
                .station()?
                .get_property::<OwnedObjectPath>("ConnectedNetwork")?
                == *path)
        })
    }
}

impl Driver for Iwd {
    fn backend(&self) -> Backend {
        Backend::Iwd
    }

    fn scan(&self) -> Result<Vec<Network>> {
        self.refresh()?;
        let objects = objects(&self.bus)?;
        Ok(self
            .networks()?
            .into_iter()
            .filter_map(|(path, strength)| {
                let props = objects.get(&path)?.get(NETWORK)?;
                Some(Network {
                    ssid: string(props, "Name")?.into(),
                    secured: Some(string(props, "Type")? != "open"),
                    signal_percent: Some(signal(i32::from(strength) / 100)),
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        let station = self.station()?;
        if !matches!(
            station.get_property::<String>("State")?.as_str(),
            "connected" | "roaming"
        ) {
            return Ok(None);
        }
        let path: OwnedObjectPath = station.get_property("ConnectedNetwork")?;
        Ok(Some(self.bus.proxy(&path, NETWORK)?.get_property("Name")?))
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let kind = if password.is_some() { "psk" } else { "open" };
        let path = self.find(ssid, Some(kind), None)?;
        let Some(password) = password else {
            return self.join(&path);
        };
        let agent = Agent(Secret {
            owner: self.bus.owner.clone(),
            network: path.clone(),
            password: password.into(),
        });
        let manager = self
            .bus
            .proxy("/net/connman/iwd", "net.connman.iwd.AgentManager")?;
        self.bus.with_agent(manager, agent, || self.join(&path))
    }

    fn disconnect(&self) -> Result<()> {
        Ok(self.station()?.call("Disconnect", &())?)
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        Ok(objects(&self.bus)?
            .into_iter()
            .filter_map(|(path, interfaces)| {
                let name = string(interfaces.get(KNOWN)?, "Name")?;
                Some(Profile {
                    name: name.into(),
                    id: path.to_string(),
                    backend: self.backend(),
                })
            })
            .collect())
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.join(&self.find(&profile.name, None, Some(&profile.id))?)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        Ok(self.bus.proxy(&profile.id, KNOWN)?.call("Forget", &())?)
    }
}
