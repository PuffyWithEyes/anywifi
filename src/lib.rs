//! Scan for Wi-Fi networks, connect by SSID, and manage saved profiles
//! through the system Wi-Fi service.
//!
//! # Connect to a scanned network
//!
//! Run `cargo add anywifi` for the default `sync` API.
//! Use one `Wifi` handle to scan and connect on the same adapter. Pass the
//! selected [`Network`] directly to `connect`.
//!
//! ```no_run
//! # #[cfg(not(feature = "async"))]
//! fn join_home(password: &str) -> anywifi::Result<()> {
//!     let wifi = anywifi::Wifi::open(anywifi::Options::default())?;
//!     let networks = wifi.scan()?;
//!     let home = networks
//!         .iter()
//!         .find(|n| n.ssid == "Home")
//!         .ok_or(anywifi::Error::NetworkNotFound)?;
//!     wifi.connect(home, password)
//! }
//! ```
//!
//! # Async
//!
//! Set `features = ["async"]` to await the same functions at the crate root
//! with your preferred executor. Blocking calls run on a worker pool.
//! If you know the SSID, pass it directly. Use `None` for an open network.
//!
//! ```no_run
//! # #[cfg(all(feature = "async", not(feature = "sync-async")))]
//! async fn join_guest() -> anywifi::Result<()> {
//!     anywifi::connect("Guest", None).await
//! }
//! ```
//!
//! # Both interfaces
//!
//! Set `features = ["sync-async"]` to access both modules as shown on docs.rs.
//! Use `r#async` in Rust code because `async` is a keyword.
//!
//! ```no_run
//! # #[cfg(feature = "sync-async")]
//! fn saved_networks() -> anywifi::Result<Vec<anywifi::Profile>> {
//!     anywifi::sync::profiles()
//! }
//!
//! # #[cfg(feature = "sync-async")]
//! async fn reconnect(profile: &anywifi::Profile) -> anywifi::Result<()> {
//!     anywifi::r#async::connect_saved(profile).await
//! }
//! ```
//!
//! # Optional features
//!
//! - `serde` enables serialization and deserialization of [`Network`],
//!   [`Profile`] and [`Backend`]. Profiles using [`Backend::Custom`] can only
//!   be exported because custom driver names are static strings.
//! - `tracing` emits debug events on the `anywifi` target. Configure a
//!   subscriber in your application. Events contain the operation, backend and
//!   outcome. They omit SSIDs, credentials, profile data and raw errors.

use std::{
    borrow::Cow,
    io,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "tracing")]
mod diagnostics;
#[cfg(any(target_os = "solaris", target_os = "illumos"))]
mod dladm;
#[cfg(target_os = "fuchsia")]
mod fuchsia;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "openbsd")]
mod openbsd;
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "nto",
    target_os = "redox",
    target_os = "vxworks"
))]
mod supplicant;
#[cfg(windows)]
mod windows;

#[cfg(feature = "sync-async")]
pub mod r#async;
#[cfg(all(feature = "async", not(feature = "sync-async")))]
mod r#async;
#[cfg(all(feature = "async", not(feature = "sync-async")))]
pub use r#async::*;
#[cfg(not(feature = "sync-async"))]
mod sync;
#[cfg(feature = "sync-async")]
pub mod sync;
#[cfg(not(feature = "async"))]
pub use sync::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Backend {
    #[default]
    Auto,
    NetworkManager,
    ConnMan,
    Iwd,
    Iw,
    WpaSupplicant,
    WpaSupplicantDbus,
    Windows,
    OpenBsd,
    CoreWlan,
    Dladm,
    FuchsiaSl4f,
    #[cfg_attr(feature = "serde", serde(skip_deserializing))]
    Custom(#[cfg_attr(feature = "serde", serde(skip_deserializing))] &'static str),
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub backend: Backend,
    pub interface: Option<String>,
    pub control_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Network {
    pub ssid: String,
    pub secured: Option<bool>,
    pub signal_percent: Option<u8>,
}

impl AsRef<str> for Network {
    /// Borrows the SSID of a scan result.
    fn as_ref(&self) -> &str {
        &self.ssid
    }
}

pub struct Password<'a>(Option<Cow<'a, str>>);

impl<'a, S> From<&'a S> for Password<'a>
where
    S: AsRef<str> + ?Sized,
{
    fn from(value: &'a S) -> Self {
        Self(Some(Cow::Borrowed(value.as_ref())))
    }
}

impl From<String> for Password<'_> {
    fn from(value: String) -> Self {
        Self(Some(Cow::Owned(value)))
    }
}

impl<'a> From<Cow<'a, str>> for Password<'a> {
    fn from(value: Cow<'a, str>) -> Self {
        Self(Some(value))
    }
}

impl<'a> From<Option<&'a str>> for Password<'a> {
    fn from(value: Option<&'a str>) -> Self {
        Self(value.map(Cow::Borrowed))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Profile {
    pub name: String,
    pub id: String,
    pub backend: Backend,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("expected a 1-32 byte SSID without control characters")]
    InvalidSsid,
    #[error("expected an 8-63 byte passphrase without control characters")]
    InvalidPassword,
    #[error("invalid Wi-Fi interface")]
    InvalidInterface,
    #[error("the selected Wi-Fi backend cannot perform this operation")]
    Unsupported,
    #[error("no supported Wi-Fi service is available")]
    NoBackend,
    #[error("no matching Wi-Fi adapter")]
    NoAdapter,
    #[error("no matching Wi-Fi network with the requested security")]
    NetworkNotFound,
    #[error("Wi-Fi profile not found")]
    ProfileNotFound,
    #[error("permission denied by the Wi-Fi service")]
    PermissionDenied,
    #[error("Wi-Fi operation timed out")]
    Timeout,
    #[error("Wi-Fi connection failed")]
    ConnectionFailed,
    #[error("invalid response from the Wi-Fi service")]
    InvalidResponse,
    #[error("{0}")]
    Service(String),
    #[error("{0}")]
    Io(#[source] io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::Io(error),
        }
    }
}

pub type Result<Output> = std::result::Result<Output, Error>;

pub trait Driver
where
    Self: Send,
{
    /// Returns the backend identifier shared by all profiles from this driver.
    fn backend(&self) -> Backend;

    /// Returns visible networks. Wifi sorts and deduplicates the results.
    fn scan(&self) -> Result<Vec<Network>>;

    /// Returns the SSID of the associated network, or None when disconnected.
    fn current(&self) -> Result<Option<String>>;

    /// Joins the requested network. None selects an open network.
    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()>;

    /// Disconnects the selected adapter.
    fn disconnect(&self) -> Result<()>;

    /// Lists profiles with identifiers that can be used to connect or forget.
    /// Drivers without profile management return Unsupported.
    fn profiles(&self) -> Result<Vec<Profile>> {
        Err(Error::Unsupported)
    }

    /// Joins a network using the credentials managed by this driver.
    fn connect_saved(&self, _profile: &Profile) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Removes the specified profile from the driver configuration.
    fn forget(&self, _profile: &Profile) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Persists configuration changes when the service needs an explicit save.
    fn save_profiles(&self) -> Result<()> {
        Err(Error::Unsupported)
    }
}

fn driver(options: &Options) -> Result<Box<dyn Driver>> {
    if options.interface.as_deref().is_some_and(|s| {
        s.is_empty() || s.contains('\0') || cfg!(unix) && s.contains('/') || matches!(s, "." | "..")
    }) {
        return Err(Error::InvalidInterface);
    }
    #[cfg(target_os = "linux")]
    return linux::open(options);
    #[cfg(target_os = "fuchsia")]
    return fuchsia::open(options);
    #[cfg(target_os = "macos")]
    return macos::open(options);
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    return dladm::open(options);
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "nto",
        target_os = "redox",
        target_os = "vxworks"
    ))]
    return supplicant::open(options);
    #[cfg(target_os = "openbsd")]
    return openbsd::open(options);
    #[cfg(windows)]
    return windows::open(options);
    #[cfg(not(any(
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "macos",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "nto",
        target_os = "redox",
        target_os = "vxworks",
        target_os = "openbsd",
        windows
    )))]
    Err(Error::NoBackend)
}

fn validate(ssid: &str, password: Option<&str>) -> Result<()> {
    if !(1..=32).contains(&ssid.len()) || ssid.chars().any(char::is_control) {
        return Err(Error::InvalidSsid);
    }
    if password.is_some_and(|p| !(8..=63).contains(&p.len()) || p.chars().any(char::is_control)) {
        return Err(Error::InvalidPassword);
    }
    Ok(())
}

fn wait<F>(seconds: u64, mut done: F) -> Result<()>
where
    F: FnMut() -> Result<bool>,
{
    let start = Instant::now();
    while !done()? {
        if start.elapsed() >= Duration::from_secs(seconds) {
            return Err(Error::Timeout);
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "nto",
    target_os = "redox",
    target_os = "vxworks"
))]
fn signal(dbm: i32) -> u8 {
    ((dbm.clamp(-100, -50) + 100) * 2) as u8
}

#[cfg(not(any(
    target_os = "fuchsia",
    target_os = "macos",
    target_os = "solaris",
    target_os = "illumos"
)))]
fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}
