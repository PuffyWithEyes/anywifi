# anywifi

Scan for Wi-Fi networks, connect by SSID, and manage saved profiles
through the system Wi-Fi service.

Run `cargo add anywifi` for the default `sync` API.
Use one `Wifi` handle to scan and connect on the same adapter.

```rust
fn join_home(password: &str) -> anywifi::Result<()> {
    let wifi = anywifi::Wifi::open(anywifi::Options::default())?;
    let networks = wifi.scan()?;
    let home = networks
        .iter()
        .find(|n| n.ssid == "Home")
        .ok_or(anywifi::Error::NetworkNotFound)?;
    wifi.connect(home, password)
}
```

Enable `async` to await calls such as `anywifi::connect("Guest", None).await`.
Use `None` for an open network.

Enable `sync-async` to use both `anywifi::sync` and `anywifi::r#async`.
The async API works with any executor.

## Optional features

- `serde` serializes networks and profiles. Only built-in backends can be deserialized.
- `tracing` emits debug events for backend selection and Wi-Fi operations.
  Filter by `anywifi=debug` in your application.

[API documentation and examples](https://docs.rs/anywifi)
