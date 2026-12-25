use std::{
    io::Write,
    process::{self, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{Backend, Driver, Error, Network, Options, Profile, Result, wait};

struct Dladm(String);

fn dladm(args: &[&str], secret: Option<&str>) -> Result<String> {
    let mut child = Command::new("/usr/sbin/dladm")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if secret.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = match (secret, child.stdin.take()) {
        (Some(pass), Some(mut input)) => writeln!(input, "{pass}"),
        _ => Ok(()),
    };
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        if message.contains("permission")
            || message.contains("privilege")
            || message.contains("authorization")
        {
            return Err(Error::PermissionDenied);
        }
        return Err(Error::Service(format!("dladm {} failed", args[0])));
    }
    sent?;
    String::from_utf8(output.stdout).map_err(|_| Error::InvalidResponse)
}

fn fields(line: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ':' => values.push(std::mem::take(&mut field)),
            '\\' => field.push(chars.next().unwrap_or('\\')),
            _ => field.push(c),
        }
    }
    values.push(field);
    values
}

pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if !matches!(options.backend, Backend::Auto | Backend::Dladm) {
        return Err(Error::NoBackend);
    }
    let links = dladm(&["show-wifi", "-p", "-o", "link,status"], None)?;
    let link = links
        .lines()
        .map(fields)
        .filter(|row| {
            row.len() == 2
                && options
                    .interface
                    .as_ref()
                    .is_none_or(|name| name == &row[0])
        })
        .max_by_key(|row| row[1] == "connected")
        .ok_or(Error::NoAdapter)?;
    Ok(Box::new(Dladm(link[0].clone())))
}

impl Dladm {
    fn join(&self, ssid: &str, key: Option<&str>) -> Result<()> {
        let mut args = vec!["connect-wifi", "-e", ssid, "-s"];
        match key {
            Some(id) => args.extend(["wpa", "-k", id]),
            None => args.push("none"),
        }
        args.push(&self.0);
        dladm(&args, None)?;
        wait(15, || Ok(self.current()?.as_deref() == Some(ssid)))
    }
}

impl Driver for Dladm {
    fn backend(&self) -> Backend {
        Backend::Dladm
    }

    fn scan(&self) -> Result<Vec<Network>> {
        let data = dladm(
            &["scan-wifi", "-p", "-o", "essid,sec,strength", &self.0],
            None,
        )?;
        Ok(data
            .lines()
            .map(fields)
            .filter_map(|row| {
                let [ssid, sec, level] = row.as_slice() else {
                    return None;
                };
                Some(Network {
                    ssid: ssid.clone(),
                    secured: Some(sec != "none"),
                    signal_percent: match level.as_str() {
                        "excellent" => Some(100),
                        "very good" => Some(80),
                        "good" => Some(60),
                        "weak" => Some(40),
                        "very weak" => Some(20),
                        _ => None,
                    },
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        let data = dladm(&["show-wifi", "-p", "-o", "status,essid", &self.0], None)?;
        match fields(data.lines().next().ok_or(Error::NoAdapter)?).as_slice() {
            [status, ssid] if status == "connected" => Ok(Some(ssid.clone())),
            [status, _] if status == "disconnected" => Ok(None),
            _ => Err(Error::InvalidResponse),
        }
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let Some(pass) = password else {
            return self.join(ssid, None);
        };
        if pass.starts_with(char::is_whitespace) {
            return Err(Error::InvalidPassword);
        }
        let name = format!("anywifi.{ssid}");
        let permanent = name.len() < 32
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && !self.profiles()?.iter().any(|p| p.id == name);
        let id = if permanent {
            name
        } else {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos();
            format!("awtmp-{:x}-{nanos:x}", process::id())
        };
        let mut create = vec!["create-secobj", "-c", "wpa", "-f", "/dev/fd/0"];
        if !permanent {
            create.push("-t");
        }
        create.push(&id);
        dladm(&create, Some(pass))?;
        let result = self.join(ssid, Some(&id));
        if !permanent {
            dladm(&["delete-secobj", "-t", &id], None)?;
        } else if result.is_err() {
            dladm(&["delete-secobj", &id], None)?;
        }
        result
    }

    fn disconnect(&self) -> Result<()> {
        dladm(&["disconnect-wifi", &self.0], None)?;
        Ok(())
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        let objects = dladm(&["show-secobj", "-p", "-o", "object,class"], None)?;
        Ok(objects
            .lines()
            .map(fields)
            .filter_map(|row| {
                let [id, class] = row.as_slice() else {
                    return None;
                };
                let name = id.strip_prefix("anywifi.")?;
                class.eq_ignore_ascii_case("wpa").then(|| {
                    Profile {
                        name: name.into(),
                        id: id.clone(),
                        backend: self.backend(),
                    }
                })
            })
            .collect())
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.join(&profile.name, Some(&profile.id))
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        dladm(&["delete-secobj", &profile.id], None)?;
        Ok(())
    }
}
