use std::{
    io::{Read, Write},
    net::{Ipv6Addr, SocketAddr, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use serde_json::{Value, json};

use crate::{Backend, Driver, Error, Network, Options, Profile, Result, wait};

struct Sl4f;

static IN_USE: AtomicBool = AtomicBool::new(false);

fn call(method: &str, params: Value) -> Result<Value> {
    let endpoint = SocketAddr::from((Ipv6Addr::LOCALHOST, 80));
    let mut socket = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))?;
    socket.set_read_timeout(Some(Duration::from_secs(15)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request = json!({
        "id": "anywifi.1",
        "method": format!("wlan_policy.{method}"),
        "params": params
    })
    .to_string();
    write!(
        socket,
        "POST / HTTP/1.0\r\nHost: [::1]\r\nContent-Type: application/json\r\nContent-Length: \
         {}\r\nConnection: close\r\n\r\n{}",
        request.len(),
        request
    )?;
    let mut response = String::new();
    socket.take(2 * 1024 * 1024).read_to_string(&mut response)?;
    let (headers, body) = response
        .split_once("\r\n\r\n")
        .ok_or(Error::InvalidResponse)?;
    if headers.split_whitespace().nth(1) != Some("200") {
        return Err(Error::InvalidResponse);
    }
    let mut json: Value = serde_json::from_str(body).map_err(|_| Error::InvalidResponse)?;
    if !json["error"].is_null() {
        return Err(Error::Service(format!("SL4F rejected {method}")));
    }
    Ok(json.get_mut("result").ok_or(Error::InvalidResponse)?.take())
}

/// Requires an explicitly selected and trusted local SL4F development service.
/// SL4F may log RPC arguments and takes exclusive control of WLAN policy.
pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if options.backend != Backend::FuchsiaSl4f {
        return Err(Error::NoBackend);
    }
    if options.interface.is_some() {
        return Err(Error::InvalidInterface);
    }
    if IN_USE.swap(true, Ordering::AcqRel) {
        return Err(Error::Service("WLAN policy controller in use".into()));
    }
    if let Err(e) = call("create_client_controller", json!({})) {
        IN_USE.store(false, Ordering::Release);
        return Err(e);
    }
    Ok(Box::new(Sl4f))
}

impl Drop for Sl4f {
    fn drop(&mut self) {
        let _ = call("drop_client_controller", json!({}));
        IN_USE.store(false, Ordering::Release);
    }
}

impl Sl4f {
    fn join(&self, ssid: &str, security: &str) -> Result<()> {
        call("start_client_connections", json!({}))?;
        let status = call(
            "connect",
            json!({"target_ssid": ssid, "security_type": security}),
        )?;
        if status != "Acknowledged" && status != "RejectedDuplicateRequest" {
            return Err(Error::ConnectionFailed);
        }
        wait(30, || Ok(self.current()?.as_deref() == Some(ssid)))
    }
}

impl Driver for Sl4f {
    fn backend(&self) -> Backend {
        Backend::FuchsiaSl4f
    }

    fn scan(&self) -> Result<Vec<Network>> {
        let data = call("scan_for_networks", json!({}))?;
        data.as_array()
            .ok_or(Error::InvalidResponse)?
            .iter()
            .map(|name| {
                Ok(Network {
                    ssid: name.as_str().ok_or(Error::InvalidResponse)?.into(),
                    secured: None,
                    signal_percent: None,
                })
            })
            .collect()
    }

    fn current(&self) -> Result<Option<String>> {
        call("set_new_update_listener", json!({}))?;
        let update = call("get_update", json!({}))?;
        Ok(update["networks"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|network| network["state"] == "Connected")
            .and_then(|n| n["id"]["ssid"].as_str())
            .map(str::to_owned))
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let security = if password.is_some() { "wpa2" } else { "none" };
        call(
            "save_network",
            json!({"target_ssid": ssid, "security_type": security, "target_pwd": password.unwrap_or_default()}),
        )?;
        self.join(ssid, security)
    }

    fn disconnect(&self) -> Result<()> {
        call("stop_client_connections", json!({}))?;
        Ok(())
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        let data = call("get_saved_networks", json!({}))?;
        data.as_array()
            .ok_or(Error::InvalidResponse)?
            .iter()
            .map(|entry| {
                let name = entry["ssid"].as_str().ok_or(Error::InvalidResponse)?;
                let security = entry["security_type"]
                    .as_str()
                    .ok_or(Error::InvalidResponse)?;
                Ok(Profile {
                    id: format!("{}:{name}", security.to_ascii_lowercase()),
                    name: name.into(),
                    backend: self.backend(),
                })
            })
            .collect()
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        let (security, _) = profile.id.split_once(':').ok_or(Error::ProfileNotFound)?;
        self.join(&profile.name, security)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        let (security, _) = profile.id.split_once(':').ok_or(Error::ProfileNotFound)?;
        call(
            "remove_network",
            json!({"target_ssid": profile.name, "security_type": security}),
        )?;
        Ok(())
    }
}
