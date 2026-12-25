use crate::{Backend, Error, Result};

pub(super) fn report<Output>(operation: &'static str, backend: Backend, result: &Result<Output>) {
    let backend = match backend {
        Backend::Auto => "auto",
        Backend::NetworkManager => "network_manager",
        Backend::ConnMan => "connman",
        Backend::Iwd => "iwd",
        Backend::Iw => "iw",
        Backend::WpaSupplicant => "wpa_supplicant",
        Backend::WpaSupplicantDbus => "wpa_supplicant_dbus",
        Backend::Windows => "windows",
        Backend::OpenBsd => "openbsd",
        Backend::CoreWlan => "core_wlan",
        Backend::Dladm => "dladm",
        Backend::FuchsiaSl4f => "fuchsia_sl4f",
        Backend::Custom(_) => "custom",
    };
    let outcome = match result {
        Ok(_) => "success",
        Err(Error::InvalidSsid) => "invalid_ssid",
        Err(Error::InvalidPassword) => "invalid_password",
        Err(Error::InvalidInterface) => "invalid_interface",
        Err(Error::Unsupported) => "unsupported",
        Err(Error::NoBackend) => "no_backend",
        Err(Error::NoAdapter) => "no_adapter",
        Err(Error::NetworkNotFound) => "network_not_found",
        Err(Error::ProfileNotFound) => "profile_not_found",
        Err(Error::PermissionDenied) => "permission_denied",
        Err(Error::Timeout) => "timeout",
        Err(Error::ConnectionFailed) => "connection_failed",
        Err(Error::InvalidResponse) => "invalid_response",
        Err(Error::Service(_)) => "service_error",
        Err(Error::Io(_)) => "io_error",
    };
    tracing::debug!(target: "anywifi", operation, backend, outcome);
}
