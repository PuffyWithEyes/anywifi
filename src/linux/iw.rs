use std::{io, process::Command};

use crate::{Backend, Driver, Error, Network, Result, signal, supplicant::decode, wait};

struct Iw(String);

fn run(args: &[&str]) -> Result<String> {
    let output = match Command::new("iw").args(args).env("LC_ALL", "C").output() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NoBackend),
        output => output?,
    };
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        if message.contains("Operation not permitted") || message.contains("Permission denied") {
            return Err(Error::PermissionDenied);
        }
        return Err(Error::Service(message.trim().to_owned()));
    }
    String::from_utf8(output.stdout).map_err(|_| Error::InvalidResponse)
}

pub(super) fn open(interface: Option<&str>) -> Result<Box<dyn Driver>> {
    let devices = run(&["dev"])?;
    let mut name = None;
    let mut first = None;
    for line in devices.lines().map(str::trim) {
        if let Some(iface) = line.strip_prefix("Interface ") {
            name = Some(iface);
        } else if line == "type managed"
            && let Some(iface) = name.take()
        {
            if interface.is_some_and(|s| s != iface) {
                continue;
            }
            let device = Iw(iface.into());
            if device.current()?.is_some() {
                return Ok(Box::new(device));
            }
            first.get_or_insert(device);
        }
    }
    Ok(Box::new(first.ok_or(Error::NoAdapter)?))
}

impl Driver for Iw {
    fn backend(&self) -> Backend {
        Backend::Iw
    }

    fn scan(&self) -> Result<Vec<Network>> {
        let scan = run(&["dev", &self.0, "scan"])?;
        Ok(scan
            .split("\nBSS ")
            .filter_map(|block| {
                let mut lines = block.lines().map(str::trim_start);
                let ssid = decode(lines.find_map(|l| l.strip_prefix("SSID: "))?).ok()?;
                let level = block.lines().find_map(|line| {
                    line.trim_start()
                        .strip_prefix("signal: ")?
                        .split_whitespace()
                        .next()?
                        .parse::<f32>()
                        .ok()
                });
                let secured = block.lines().map(str::trim_start).any(|s| {
                    s.starts_with("capability:") && s.contains("Privacy")
                        || s.starts_with("RSN:")
                        || s.starts_with("WPA:")
                });
                Some(Network {
                    ssid,
                    secured: Some(secured),
                    signal_percent: level.map(|v| signal(v as i32)),
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        let link = run(&["dev", &self.0, "link"])?;
        link.lines()
            .find_map(|line| line.trim_start().strip_prefix("SSID: "))
            .map(decode)
            .transpose()
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        if password.is_some() {
            return Err(Error::Unsupported);
        }
        run(&["dev", &self.0, "connect", ssid])?;
        wait(15, || Ok(self.current()?.as_deref() == Some(ssid)))
    }

    fn disconnect(&self) -> Result<()> {
        run(&["dev", &self.0, "disconnect"])?;
        Ok(())
    }
}
