use std::{
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt},
        net::UnixDatagram,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use crate::{Backend, Driver, Error, Network, Options, Profile, Result, hex, signal, wait};

struct Supplicant {
    path: PathBuf,
}

struct SocketDir(PathBuf);

impl SocketDir {
    fn create() -> Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..128 {
            let path = std::env::temp_dir().join(format!(
                "anywifi-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Service(
            "cannot create a Wi-Fi control socket directory".into(),
        ))
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("ctrl"));
        let _ = fs::remove_dir(&self.0);
    }
}

struct Control {
    socket: UnixDatagram,
    _dir: SocketDir,
}

impl Control {
    fn open(path: &Path) -> Result<Self> {
        let dir = SocketDir::create()?;
        let socket = UnixDatagram::bind(dir.0.join("ctrl"))?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        socket.connect(path)?;
        Ok(Self { socket, _dir: dir })
    }

    fn read(&self) -> Result<String> {
        let mut buffer = vec![0; 65536];
        let size = self.socket.recv(&mut buffer)?;
        buffer.truncate(size);
        String::from_utf8(buffer).map_err(|_| Error::InvalidResponse)
    }

    fn request(&self, command: &str) -> Result<String> {
        self.socket.send(command.as_bytes())?;
        let response = self.read()?;
        if response.starts_with("FAIL") || response.starts_with("UNKNOWN COMMAND") {
            return Err(Error::Service(format!(
                "wpa_supplicant rejected {}",
                command.split_whitespace().next().unwrap_or_default()
            )));
        }
        Ok(response)
    }

    fn ok(&self, command: &str) -> Result<()> {
        match self.request(command)?.trim() {
            "OK" => Ok(()),
            _ => Err(Error::InvalidResponse),
        }
    }

    fn scan(&self) -> Result<()> {
        self.ok("ATTACH")?;
        let result = (|| {
            self.socket.send(b"SCAN")?;
            let start = Instant::now();
            loop {
                let left = Duration::from_secs(15)
                    .checked_sub(start.elapsed())
                    .filter(|d| !d.is_zero())
                    .ok_or(Error::Timeout)?;
                self.socket.set_read_timeout(Some(left))?;
                let line = self.read()?;
                if line
                    .split_once('>')
                    .is_some_and(|(_, event)| event.starts_with("CTRL-EVENT-SCAN-RESULTS"))
                {
                    return Ok(());
                }
                if line.starts_with("FAIL") && !line.starts_with("FAIL-BUSY")
                    || line.contains(">CTRL-EVENT-SCAN-FAILED")
                {
                    return Err(Error::Service("wpa_supplicant scan failed".into()));
                }
            }
        })();
        let _ = self.socket.send(b"DETACH");
        result
    }
}

pub(super) fn open(options: &Options) -> Result<Box<dyn Driver>> {
    if !matches!(options.backend, Backend::Auto | Backend::WpaSupplicant) {
        return Err(Error::NoBackend);
    }
    let mut dirs = match &options.control_dir {
        Some(dir) => vec![dir.clone()],
        None => {
            vec![
                PathBuf::from("/var/run/wpa_supplicant"),
                PathBuf::from("/run/wpa_supplicant"),
            ]
        },
    };
    if cfg!(target_os = "nto") && options.control_dir.is_none() {
        for entry in fs::read_dir("/var/run")? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("wpa_supplicant-")
                && entry.file_type()?.is_dir()
            {
                dirs.push(entry.path());
            }
        }
    }
    let mut paths = Vec::new();
    let mut error = Error::NoBackend;
    for dir in dirs {
        let entries = match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                error = e.into();
                continue;
            },
            Ok(entries) => entries,
        };
        if matches!(error, Error::NoBackend) {
            error = Error::NoAdapter;
        }
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if options.interface.as_deref().is_some_and(|s| s != name) {
                continue;
            }
            if entry.file_type()?.is_socket() && !name.starts_with("p2p-") && name != "global" {
                paths.push(entry.path().canonicalize()?);
            }
        }
    }
    paths.sort();
    paths.dedup();
    let mut fallback = None;
    for path in paths {
        let driver = Supplicant { path };
        match driver.current() {
            Ok(Some(_)) => return Ok(Box::new(driver)),
            Ok(None) if fallback.is_none() => fallback = Some(driver),
            Err(e) => error = e,
            _ => {},
        }
    }
    fallback
        .map(|s| Box::new(s) as Box<dyn Driver>)
        .ok_or(error)
}

pub(super) fn decode(text: &str) -> Result<String> {
    let mut bytes = text.bytes();
    let mut result = Vec::new();
    while let Some(b) = bytes.next() {
        result.push(if b == b'\\' {
            match bytes.next().ok_or(Error::InvalidResponse)? {
                b'x' => {
                    let mut digit = || {
                        bytes
                            .next()
                            .and_then(|b| (b as char).to_digit(16))
                            .ok_or(Error::InvalidResponse)
                    };
                    (digit()? * 16 + digit()?) as u8
                },
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'e' => 27,
                other => other,
            }
        } else {
            b
        });
    }
    String::from_utf8(result).map_err(|_| Error::InvalidResponse)
}

fn field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|line| line.strip_prefix(key))
}

impl Supplicant {
    fn control(&self) -> Result<Control> {
        Control::open(&self.path)
    }

    fn select(&self, ctrl: &Control, id: &str) -> Result<()> {
        let networks = ctrl.request("LIST_NETWORKS")?;
        let previous = networks
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut fields = line.split('\t');
                let number = fields.next()?.parse::<u32>().ok()?;
                let flags = fields.nth(2)?;
                (!flags.contains("[DISABLED]")).then_some(number)
            })
            .collect::<Vec<_>>();
        ctrl.ok(&format!("SELECT_NETWORK {id}"))?;
        let result = wait(30, || {
            let status = ctrl.request("STATUS")?;
            Ok(field(&status, "wpa_state=") == Some("COMPLETED")
                && field(&status, "id=") == Some(id))
        });
        let mut restored = Ok(());
        for number in previous {
            if number.to_string() != id
                && let Err(error) = ctrl.ok(&format!("ENABLE_NETWORK {number} no-connect"))
            {
                restored = Err(error);
            }
        }
        result.and(restored)
    }
}

impl Driver for Supplicant {
    fn backend(&self) -> Backend {
        Backend::WpaSupplicant
    }

    fn scan(&self) -> Result<Vec<Network>> {
        self.control()?.scan()?;
        let results = self.control()?.request("SCAN_RESULTS")?;
        Ok(results
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut fields = line.splitn(5, '\t');
                let level = fields.nth(2)?.parse::<i32>().ok()?;
                let flags = fields.next()?;
                let ssid = decode(fields.next()?).ok()?;
                Some(Network {
                    ssid,
                    secured: Some(
                        ["WPA", "RSN", "WEP", "OWE", "SAE"]
                            .iter()
                            .any(|key| flags.contains(key)),
                    ),
                    signal_percent: (level < 0).then(|| signal(level)),
                })
            })
            .collect())
    }

    fn current(&self) -> Result<Option<String>> {
        let status = self.control()?.request("STATUS")?;
        match field(&status, "wpa_state=") {
            Some("COMPLETED") => {
                decode(field(&status, "ssid=").ok_or(Error::InvalidResponse)?).map(Some)
            },
            Some(_) => Ok(None),
            None => Err(Error::InvalidResponse),
        }
    }

    fn connect(&self, ssid: &str, password: Option<&str>) -> Result<()> {
        let ctrl = self.control()?;
        let id = ctrl
            .request("ADD_NETWORK")?
            .trim()
            .parse::<u32>()
            .map_err(|_| Error::InvalidResponse)?;
        let result = (|| {
            ctrl.ok(&format!("SET_NETWORK {id} ssid {}", hex(ssid)))?;
            if let Some(pass) = password {
                ctrl.ok(&format!("SET_NETWORK {id} key_mgmt WPA-PSK"))?;
                ctrl.ok(&format!("SET_NETWORK {id} psk \"{pass}\""))?;
            } else {
                ctrl.ok(&format!("SET_NETWORK {id} key_mgmt NONE"))?;
            }
            self.select(&ctrl, &id.to_string())
        })();
        if result.is_err() {
            let _ = ctrl.ok(&format!("REMOVE_NETWORK {id}"));
        }
        result
    }

    fn disconnect(&self) -> Result<()> {
        self.control()?.ok("DISCONNECT")
    }

    fn profiles(&self) -> Result<Vec<Profile>> {
        let networks = self.control()?.request("LIST_NETWORKS")?;
        Ok(networks
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut fields = line.split('\t');
                let id = fields.next()?.parse::<u32>().ok()?.to_string();
                Some(Profile {
                    id,
                    name: decode(fields.next()?).ok()?,
                    backend: self.backend(),
                })
            })
            .collect())
    }

    fn save_profiles(&self) -> Result<()> {
        self.control()?.ok("SAVE_CONFIG")
    }

    fn connect_saved(&self, profile: &Profile) -> Result<()> {
        self.select(&self.control()?, &profile.id)
    }

    fn forget(&self, profile: &Profile) -> Result<()> {
        self.control()?
            .ok(&format!("REMOVE_NETWORK {}", profile.id))
    }
}
