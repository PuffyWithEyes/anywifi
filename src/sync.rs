use std::borrow::Borrow;

use crate::{
    Backend, Driver, Error, Network, Options, Password, Profile, Result, driver, validate,
};

pub struct Wifi(Box<dyn Driver>);

impl Wifi {
    /// Selects a running service and adapter once for all subsequent
    /// operations. The interface is a device name or a Windows adapter
    /// description. A custom control directory selects the wpa_supplicant
    /// socket. On Fuchsia explicitly select FuchsiaSl4f only on a trusted
    /// development image. SL4F can log arguments including passwords.
    pub fn open<O>(options: O) -> Result<Self>
    where
        O: Borrow<Options>,
    {
        let options = options.borrow();
        let result = driver(options).map(Self);
        #[cfg(feature = "tracing")]
        {
            let backend = result.as_ref().map_or(options.backend, Self::backend);
            crate::diagnostics::report("open", backend, &result);
        }
        result
    }

    /// Uses an application-supplied Wi-Fi driver, for example on a custom
    /// device image.
    pub fn from_driver<D>(driver: D) -> Self
    where
        D: Driver + 'static,
    {
        Self(Box::new(driver))
    }

    /// Returns the service selected when this handle was opened.
    pub fn backend(&self) -> Backend {
        self.0.backend()
    }

    fn report<Output>(&self, _operation: &'static str, result: Result<Output>) -> Result<Output> {
        #[cfg(feature = "tracing")]
        crate::diagnostics::report(_operation, self.backend(), &result);
        result
    }

    /// Returns visible UTF-8 networks, strongest first, merging access points
    /// with the same SSID and security.
    pub fn scan(&self) -> Result<Vec<Network>> {
        let mut networks = self.report("scan", self.0.scan())?;
        networks.retain(|n| validate(&n.ssid, None).is_ok());
        networks.sort_by_key(|n| std::cmp::Reverse(n.signal_percent));
        let mut seen = std::collections::HashSet::new();
        networks.retain(|n| seen.insert((n.ssid.clone(), n.secured)));
        Ok(networks)
    }

    /// Returns the current SSID, or None when the adapter is disconnected.
    pub fn current(&self) -> Result<Option<String>> {
        self.report("current", self.0.current())
    }

    /// Accepts an SSID or a Network from scan(), by value or by reference.
    /// Pass None for an open network or a passphrase for a personal network.
    /// The service may remember credentials. Association does not guarantee
    /// internet access.
    pub fn connect<'a, S, P>(&self, network: S, password: P) -> Result<()>
    where
        S: AsRef<str>,
        P: Into<Password<'a>>,
    {
        let ssid = network.as_ref();
        let password = password.into();
        let password = password.0.as_deref();
        validate(ssid, password)?;
        self.join(ssid, password)
    }

    fn join(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        self.report("connect", self.0.connect(ssid, password))
    }

    /// Leaves the current network and keeps its saved profile.
    pub fn disconnect(&self) -> Result<()> {
        self.report("disconnect", self.0.disconnect())
    }

    /// Lists profiles known to the service, including runtime-only entries.
    pub fn profiles(&self) -> Result<Vec<Profile>> {
        self.report("profiles", self.0.profiles())
    }

    /// Asks wpa_supplicant to rewrite its complete configuration, including
    /// credentials. Requires update_config. Other services manage persistence
    /// themselves and return Unsupported.
    pub fn save_profiles(&self) -> Result<()> {
        self.report("save_profiles", self.0.save_profiles())
    }

    fn check(&self, profile: &Profile) -> Result<()> {
        if profile.backend != self.backend() || !self.0.profiles()?.contains(profile) {
            return Err(Error::ProfileNotFound);
        }
        Ok(())
    }

    /// Joins a network using a profile from [`Self::profiles`].
    /// Returns ProfileNotFound if the service no longer lists it.
    pub fn connect_saved<P>(&self, profile: P) -> Result<()>
    where
        P: Borrow<Profile>,
    {
        let profile = profile.borrow();
        let result = self
            .check(profile)
            .and_then(|()| self.0.connect_saved(profile));
        self.report("connect_saved", result)
    }

    /// Removes one profile from the selected service. This can disconnect the
    /// adapter.
    pub fn forget<P>(&self, profile: P) -> Result<()>
    where
        P: Borrow<Profile>,
    {
        let profile = profile.borrow();
        let result = self.check(profile).and_then(|()| self.0.forget(profile));
        self.report("forget", result)
    }
}

fn default_wifi() -> Result<Wifi> {
    Wifi::open(Options::default())
}

/// Scans on the automatically selected adapter and lists the strongest
/// visible networks first.
pub fn scan() -> Result<Vec<Network>> {
    default_wifi()?.scan()
}

/// Returns the SSID of the automatically selected adapter, or None if idle.
pub fn current() -> Result<Option<String>> {
    default_wifi()?.current()
}

/// Connects using an SSID or a Network from scan(). Pass None for an open
/// network or an 8 to 63 byte passphrase for a personal network. The SSID
/// must contain 1 to 32 bytes. The Wi-Fi service may store credentials.
pub fn connect<'a, S, P>(network: S, password: P) -> Result<()>
where
    S: AsRef<str>,
    P: Into<Password<'a>>,
{
    let ssid = network.as_ref();
    let password = password.into();
    let password = password.0.as_deref();
    validate(ssid, password)?;
    default_wifi()?.join(ssid, password)
}

/// Disconnects the automatically selected adapter from its current network.
pub fn disconnect() -> Result<()> {
    default_wifi()?.disconnect()
}

/// Lists profiles known to the selected service, including temporary entries.
pub fn profiles() -> Result<Vec<Profile>> {
    default_wifi()?.profiles()
}

/// Writes all runtime networks managed by wpa_supplicant to its configuration.
pub fn save_profiles() -> Result<()> {
    default_wifi()?.save_profiles()
}

/// Joins a network using a profile returned by profiles().
pub fn connect_saved<P>(profile: P) -> Result<()>
where
    P: Borrow<Profile>,
{
    default_wifi()?.connect_saved(profile)
}

/// Removes a profile from the selected service. This can disconnect the
/// adapter if the profile is in use.
pub fn forget<P>(profile: P) -> Result<()>
where
    P: Borrow<Profile>,
{
    default_wifi()?.forget(profile)
}
