//! Stub for the red test run.
pub mod config {
    use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};
    #[derive(Clone, Debug)]
    pub struct KeySpec {
        pub host: String,
        pub header: String,
        pub prefix: String,
        pub env: Option<String>,
        pub file: Option<PathBuf>,
    }
    #[derive(Clone, Debug)]
    pub struct Config {
        pub listen: SocketAddr,
        pub token_file: Option<PathBuf>,
        pub allow_file: PathBuf,
        pub log_file: PathBuf,
        pub ca_cert: PathBuf,
        pub ca_key: PathBuf,
        pub upstream_roots: Option<PathBuf>,
        pub keys: Vec<KeySpec>,
        pub upstream_override: BTreeMap<String, String>,
    }
}
pub mod prelude {
    use std::net::SocketAddr;
    pub struct Flow {
        pub machine_id: String,
        pub parent_id: String,
        pub destination: SocketAddr,
        pub initial_bytes: Vec<u8>,
    }
    pub fn parse(_bytes: &[u8], _token: &[u8; 32]) -> Result<Flow, String> {
        Err("stub".into())
    }
    pub fn parse_token_hex(_text: &str) -> Result<[u8; 32], String> {
        Err("stub".into())
    }
}
pub mod policy {
    use smolvm_protocol::mediated_egress::Decision;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HostSource {
        Sni,
        Http,
    }
    pub struct Verdict {
        pub verdict: Decision,
        pub host: Option<String>,
        pub source: Option<HostSource>,
        pub reason: &'static str,
    }
    pub struct Policy;
    impl Policy {
        pub fn parse(_allow: &str, _keys: &[(String, bool)]) -> Result<Policy, String> {
            Ok(Policy)
        }
        pub fn decide(&self, _initial: &[u8]) -> Verdict {
            Verdict {
                verdict: Decision::Deny,
                host: None,
                source: None,
                reason: "stub",
            }
        }
    }
}
pub struct Guard;
impl Guard {
    pub fn from_config(_c: &config::Config) -> anyhow::Result<std::sync::Arc<Guard>> {
        Ok(std::sync::Arc::new(Guard))
    }
    pub async fn serve(self: std::sync::Arc<Self>, _l: tokio::net::TcpListener) {}
}
