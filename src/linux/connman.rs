use zbus::{
    blocking::Proxy,
    message::Header,
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Str},
};

use super::{Bus, Properties, Secret, flag, string};
use crate::{Backend, Driver, Error, Network, Profile, Result, wait};

const MANAGER: &str = "net.connman.Manager";
const TECHNOLOGY: &str = "net.connman.Technology";
const SERVICE: &str = "net.connman.Service";

struct ConnMan {
    bus: Bus,
    technology: OwnedObjectPath,
    interface: Option<String>,
}

struct Agent(Secret);

#[zbus::interface(name = "net.connman.Agent")]
impl Agent {
    fn request_input(
        &self,
        service: ObjectPath<'_>,
        fields: Properties,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<Properties> {
        if !fields.contains_key("Passphrase") {
            return Err(zbus::fdo::Error::NotSupported(
                "Expected a passphrase request".into(),
            ));
        }
        let pass = self.0.password(&header, &service)?;
        Ok(Properties::from([(
            "Passphrase".into(),
            OwnedValue::from(Str::from(pass)),
        )]))
    }

    fn release(&self) {}

    fn cancel(&self) {}

    fn report_error(&self, _service: ObjectPath<'_>, _error: &str) {}
}

type Entries = Vec<(OwnedObjectPath, Properties)>;

pub(super) fn open(bus: Bus, interface: Option<&str>) -> Result<Box<dyn Driver>> {
    let technologies: Entries = bus.proxy("/", MANAGER)?.call("GetTechnologies", &())?;
    let (technology, _) = technologies
        .into_iter()
        .find(|(_, p)| string(p, "Type") == Some("wifi"))
        .ok_or(Error::NoAdapter)?;
    let connman = ConnMan {
        bus,
        technology,
        interface: interface.map(str::to_owned),
    };
    if interface.is_some() && connman.services()?.is_empty() {
        return Err(Error::NoAdapter);
    }
    Ok(Box::new(connman))
}

fn connected(props: &Properties) -> bool {
    matches!(string(props, "State"), Some("ready" | "online"))
}

fn security(props: &mut Properties) -> Vec<String> {
    props
        .remove("Security")
        .and_then(|v| Vec::try_from(v).ok())
        .unwrap_or_default()
}

impl ConnMan {
    fn manager(&self) -> Result<Proxy<'_>> {
        self.bus.proxy("/", MANAGER)
    }

    fn services(&self) -> Result<Entries> {
        let mut services: Entries = self.manager()?.call("GetServices", &())?;
        services.retain_mut(|(_, props)| {
            if string(props, "Type") != Some("wifi") {
                return false;
            }
            self.interface.as_deref().is_none_or(|name| {
                props
                    .remove("Ethernet")
                    .and_then(|v| Properties::try_from(v).ok())
                    .is_some_and(|p| string(&p, "Interface") == Some(name))
            })
        });
        Ok(services)
    }

    fn refresh(&self) -> Result<()> {
        Ok(self
            .bus
            .proxy(&self.technology, TECHNOLOGY)?
            .call("Scan", &())?)
    }

    fn join(&self, path: &str) -> Result<()> {
        self.bus
            .proxy(path, SERVICE)?
            .call::<_, _, ()>("Connect", &())?;
        wait(30, || {
            Ok(self
                .services()?
                .iter()
                .any(|(p, props)| p.as_str() == path && connected(props)))
        })
    }

    fn find(&self, ssid: &str, kind: &str) -> Result<OwnedObjectPath> {
        for retry in [false, true] {
            if retry {
                self.refresh()?;
            }
            for (path, mut props) in self.services()? {
                if string(&props, "Name") == Some(ssid)
                    && security(&mut props).iter().any(|s| s == kind)
                {
                    return Ok(path);
                }
            }
        }
        Err(Error::NetworkNotFound)
    }
}

impl Driver for ConnMan {
    fn backend(&self) -> Backend {
        Backend::ConnMan
    }

    fn scan(&self) -> Result<Vec<Network>> {
        self.refresh()?;
        Ok(self
            .services()?
            .into_iter()
            .filter_map(|(_, mut props)| {
                Some(Network {
                    ssid: string(&props, "Name")?.into(),
                    signal_percent: props.get("Strength").and_then(|v| u8::try_from(v).ok()),
                    secured: Some(!security(&mut props).iter().any(|s| s == "none")),
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        Ok(self
            .services()?
            .iter()
            .find(|(_, p)| connected(p))
            .and_then(|(_, p)| string(p, "Name"))
            .map(str::to_owned))
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let kind = if password.is_some() { "psk" } else { "none" };
        let path = self.find(ssid, kind)?;
        let Some(password) = password else {
            return self.join(&path);
        };
        let agent = Agent(Secret {
            owner: self.bus.owner.clone(),
            network: path.clone(),
            password: password.into(),
        });
        self.bus
            .with_agent(self.manager()?, agent, || self.join(&path))
    }

    fn disconnect(&self) -> Result<()> {
        let (path, _) = self
            .services()?
            .into_iter()
            .find(|(_, p)| connected(p))
            .ok_or(Error::NetworkNotFound)?;
        Ok(self.bus.proxy(&path, SERVICE)?.call("Disconnect", &())?)
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        Ok(self
            .services()?
            .into_iter()
            .filter(|(_, p)| flag(p, "Favorite"))
            .filter_map(|(path, p)| {
                Some(Profile {
                    name: string(&p, "Name")?.into(),
                    id: path.to_string(),
                    backend: self.backend(),
                })
            })
            .collect())
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.join(&profile.id)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        Ok(self.bus.proxy(&profile.id, SERVICE)?.call("Remove", &())?)
    }
}
