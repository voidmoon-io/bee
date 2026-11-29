//! Fixture source for `symbols` (`file_outline` and `find_symbol`) tests.
//! Intentionally contains no `.unwrap()` calls so `decoy.rs` structural search tests stay exact.

pub const DEFAULT_PORT: u16 = 8080;

pub type EndpointId = u64;

pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

pub enum Transport {
    Tcp,
    Tls,
}

pub trait Connector {
    fn connect(&self) -> bool;
}

impl ServerConfig {
    pub fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }

    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl Connector for ServerConfig {
    fn connect(&self) -> bool {
        self.port != 0
    }
}

pub mod internal {
    pub fn normalize_host(raw: &str) -> String {
        raw.trim().to_ascii_lowercase()
    }
}
