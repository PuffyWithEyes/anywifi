use std::{
    borrow::{Borrow, Cow},
    sync::{Arc, Mutex},
};

use crate::{Backend, Driver, Error, Network, Options, Password, Profile, Result, sync, validate};

async fn unblock<R, F>(action: F) -> R
where
    R: Send + 'static,
    F: FnOnce() -> R + Send + 'static,
{
    #[cfg(feature = "tracing")]
    let action = {
        let dispatcher = tracing::dispatcher::get_default(Clone::clone);
        let span = tracing::Span::current();
        move || tracing::dispatcher::with_default(&dispatcher, || span.in_scope(action))
    };
    blocking::unblock(action).await
}

fn credentials(ssid: &str, password: Password<'_>) -> Result<(String, Option<String>)> {
    validate(ssid, password.0.as_deref())?;
    Ok((ssid.to_owned(), password.0.map(Cow::into_owned)))
}

#[derive(Clone)]
pub struct Wifi {
    inner: Arc<Mutex<sync::Wifi>>,
    backend: Backend,
}

impl Wifi {
    /// Selects an adapter and runs system calls on a worker pool independent
    /// of the application executor. Dropping a pending future does not
    /// cancel an operation already in progress. Explicitly selecting
    /// FuchsiaSl4f requires a trusted development image because SL4F can
    /// log passwords.
    pub async fn open<O>(options: O) -> Result<Self>
    where
        O: Borrow<Options>,
    {
        let options = options.borrow().clone();
        let wifi = unblock(move || sync::Wifi::open(options)).await?;
        Ok(Self::wrap(wifi))
    }

    /// Runs a custom driver on the worker pool. Cloned handles share one
    /// driver and execute its operations one at a time.
    pub fn from_driver<D>(driver: D) -> Self
    where
        D: Driver + 'static,
    {
        Self::wrap(sync::Wifi::from_driver(driver))
    }

    fn wrap(wifi: sync::Wifi) -> Self {
        Self {
            backend: wifi.backend(),
            inner: Arc::new(Mutex::new(wifi)),
        }
    }

    /// Returns the service selected when this handle was opened.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    async fn run<R, F>(&self, action: F) -> Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&sync::Wifi) -> Result<R> + Send + 'static,
    {
        let inner = self.inner.clone();
        unblock(move || {
            let wifi = inner
                .lock()
                .map_err(|_| Error::Service("Wi-Fi worker panicked".into()))?;
            action(&wifi)
        })
        .await
    }

    /// Lists visible UTF-8 networks, strongest first, merging access points
    /// with the same SSID and security.
    pub async fn scan(&self) -> Result<Vec<Network>> {
        self.run(sync::Wifi::scan).await
    }

    /// Returns the current SSID, or None when the adapter is disconnected.
    pub async fn current(&self) -> Result<Option<String>> {
        self.run(sync::Wifi::current).await
    }

    /// Accepts an SSID or a Network from scan(), by value or by reference.
    /// Pass None for an open network or a passphrase for a personal network.
    /// The Wi-Fi service may store credentials.
    pub async fn connect<'a, S, P>(&self, network: S, password: P) -> Result<()>
    where
        S: AsRef<str>,
        P: Into<Password<'a>>,
    {
        let (ssid, password) = credentials(network.as_ref(), password.into())?;
        self.run(move |w| w.connect(ssid, password.as_deref()))
            .await
    }

    /// Leaves the current network and keeps its saved profile.
    pub async fn disconnect(&self) -> Result<()> {
        self.run(sync::Wifi::disconnect).await
    }

    /// Lists profiles known to the service, including temporary entries.
    pub async fn profiles(&self) -> Result<Vec<Profile>> {
        self.run(sync::Wifi::profiles).await
    }

    /// Asks wpa_supplicant to rewrite its configuration, including credentials.
    pub async fn save_profiles(&self) -> Result<()> {
        self.run(sync::Wifi::save_profiles).await
    }

    /// Joins a network using a profile from [`Self::profiles`].
    pub async fn connect_saved<P>(&self, profile: P) -> Result<()>
    where
        P: Borrow<Profile>,
    {
        let profile = profile.borrow().clone();
        self.run(move |w| w.connect_saved(profile)).await
    }

    /// Removes a profile from the service. This can disconnect the adapter.
    pub async fn forget<P>(&self, profile: P) -> Result<()>
    where
        P: Borrow<Profile>,
    {
        let profile = profile.borrow().clone();
        self.run(move |w| w.forget(profile)).await
    }
}

/// Scans on the automatically selected adapter and lists the strongest
/// visible networks first.
pub async fn scan() -> Result<Vec<Network>> {
    unblock(sync::scan).await
}

/// Returns the SSID of the automatically selected adapter, or None if idle.
pub async fn current() -> Result<Option<String>> {
    unblock(sync::current).await
}

/// Connects using an SSID or a Network from scan(). Pass None for an open
/// network or an 8 to 63 byte passphrase for a personal network. The SSID
/// must contain 1 to 32 bytes. The Wi-Fi service may store credentials.
pub async fn connect<'a, S, P>(network: S, password: P) -> Result<()>
where
    S: AsRef<str>,
    P: Into<Password<'a>>,
{
    let (ssid, password) = credentials(network.as_ref(), password.into())?;
    unblock(move || sync::connect(ssid, password.as_deref())).await
}

/// Disconnects the automatically selected adapter from its current network.
pub async fn disconnect() -> Result<()> {
    unblock(sync::disconnect).await
}

/// Lists profiles known to the selected service, including temporary entries.
pub async fn profiles() -> Result<Vec<Profile>> {
    unblock(sync::profiles).await
}

/// Writes all runtime networks managed by wpa_supplicant to its configuration.
pub async fn save_profiles() -> Result<()> {
    unblock(sync::save_profiles).await
}

/// Joins a network using a profile returned by profiles().
pub async fn connect_saved<P>(profile: P) -> Result<()>
where
    P: Borrow<Profile>,
{
    let profile = profile.borrow().clone();
    unblock(move || sync::connect_saved(profile)).await
}

/// Removes a profile from the selected service. This can disconnect the
/// adapter if the profile is in use.
pub async fn forget<P>(profile: P) -> Result<()>
where
    P: Borrow<Profile>,
{
    let profile = profile.borrow().clone();
    unblock(move || sync::forget(profile)).await
}
