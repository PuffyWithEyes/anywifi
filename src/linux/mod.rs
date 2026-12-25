use std::{collections::HashMap, time::Duration};

use zbus::{
    blocking::{Connection, Proxy, connection, proxy::Builder},
    proxy::CacheProperties,
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue},
};

use crate::{Backend, Driver, Error, Options, Result, supplicant};

mod connman;
mod iw;
mod iwd;
mod nm;
mod wpa;

type Properties = HashMap<String, OwnedValue>;

fn string<'a>(props: &'a Properties, key: &str) -> Option<&'a str> {
    props.get(key).and_then(|v| <&str>::try_from(v).ok())
}

fn flag(props: &Properties, key: &str) -> bool {
    props
        .get(key)
        .and_then(|v| bool::try_from(v).ok())
        .unwrap_or_default()
}

impl From<zbus::Error> for Error {
    fn from(error: zbus::Error) -> Self {
        match error {
            zbus::Error::MethodError(name, _, _) => {
                match name.rsplit('.').next() {
                    Some("AccessDenied" | "PermissionDenied" | "NotAuthorized") => {
                        Self::PermissionDenied
                    },
                    Some("Timeout" | "NoReply") => Self::Timeout,
                    Some("NameHasNoOwner" | "ServiceUnknown") => Self::NoBackend,
                    _ => Self::Service(name.to_string()),
                }
            },
            zbus::Error::InputOutput(e) => Self::from(std::io::Error::from(e.kind())),
            e => Self::Service(e.to_string()),
        }
    }
}

struct Bus {
    connection: Connection,
    owner: String,
}

impl Bus {
    fn new(connection: &Connection, service: &str) -> Result<Self> {
        let proxy = Proxy::new(
            connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )?;
        let owner = proxy.call("GetNameOwner", &(service,))?;
        Ok(Self {
            connection: connection.clone(),
            owner,
        })
    }

    fn proxy<'a>(&'a self, path: &'a str, interface: &'static str) -> Result<Proxy<'a>> {
        Ok(Builder::new(&self.connection)
            .destination(self.owner.as_str())?
            .path(path)?
            .interface(interface)?
            .cache_properties(CacheProperties::No)
            .build()?)
    }

    fn with_agent<A, F>(&self, manager: Proxy<'_>, agent: A, action: F) -> Result<()>
    where
        A: zbus::object_server::Interface,
        F: FnOnce() -> Result<()>,
    {
        let path = ObjectPath::from_static_str_unchecked("/org/anywifi/agent");
        let server = self.connection.object_server();
        if !server.at(&path, agent)? {
            return Err(Error::Service("Wi-Fi agent already registered".into()));
        }
        let result = (|| {
            manager.call::<_, _, ()>("RegisterAgent", &(&path,))?;
            let result = action();
            let _ = manager.call::<_, _, ()>("UnregisterAgent", &(&path,));
            result
        })();
        server.remove::<A, _>(&path)?;
        result
    }
}

struct Secret {
    owner: String,
    network: OwnedObjectPath,
    password: String,
}

impl Secret {
    fn password(
        &self,
        header: &zbus::message::Header<'_>,
        network: &ObjectPath<'_>,
    ) -> zbus::fdo::Result<String> {
        if header.sender().map(|s| s.as_str()) == Some(self.owner.as_str())
            && self.network.as_str() == network.as_str()
        {
            Ok(self.password.clone())
        } else {
            Err(zbus::fdo::Error::AccessDenied("Unexpected request".into()))
        }
    }
}

fn probe(
    backend: Backend,
    connection: Option<&Connection>,
    options: &Options,
) -> Result<Box<dyn Driver>> {
    let interface = options.interface.as_deref();
    let bus = |name| Bus::new(connection.ok_or(Error::NoBackend)?, name);
    match backend {
        Backend::NetworkManager => nm::open(bus("org.freedesktop.NetworkManager")?, interface),
        Backend::ConnMan => connman::open(bus("net.connman")?, interface),
        Backend::Iwd => iwd::open(bus("net.connman.iwd")?, interface),
        Backend::WpaSupplicant => supplicant::open(options),
        Backend::WpaSupplicantDbus => wpa::open(bus("fi.w1.wpa_supplicant1")?, interface),
        Backend::Iw => iw::open(interface),
        _ => Err(Error::NoBackend),
    }
}

pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if options.backend == Backend::Auto && options.control_dir.is_some() {
        return supplicant::open(options);
    }
    if matches!(options.backend, Backend::Iw | Backend::WpaSupplicant) {
        return probe(options.backend, None, options);
    }
    let connection = connection::Builder::system()
        .and_then(|b| b.method_timeout(Duration::from_secs(45)).build());
    if options.backend != Backend::Auto {
        return probe(options.backend, Some(&connection?), options);
    }
    let mut error = Error::NoBackend;
    for backend in [
        Backend::NetworkManager,
        Backend::ConnMan,
        Backend::Iwd,
        Backend::WpaSupplicant,
        Backend::WpaSupplicantDbus,
        Backend::Iw,
    ] {
        if backend == Backend::Iw && !matches!(error, Error::NoBackend | Error::NoAdapter) {
            break;
        }
        let result = probe(backend, connection.as_ref().ok(), options);
        #[cfg(feature = "tracing")]
        crate::diagnostics::report("probe", backend, &result);
        match result {
            Err(Error::NoBackend) => {},
            Err(Error::NoAdapter) if matches!(error, Error::NoBackend) => error = Error::NoAdapter,
            Err(Error::NoAdapter) => {},
            Err(e) if backend == Backend::WpaSupplicant => error = e,
            other => return other,
        }
    }
    if matches!(error, Error::NoBackend)
        && let Err(e) = connection
    {
        match e {
            zbus::Error::InputOutput(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) => {},
            e => return Err(e.into()),
        }
    }
    Err(error)
}
