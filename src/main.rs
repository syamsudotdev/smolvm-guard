use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: smolvm-guard CONFIG.toml";

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let config = match smolvm_guard::config::Config::load(&PathBuf::from(path)) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("smolvm-guard: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    match smolvm_guard::run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("smolvm-guard: {error:#}");
            ExitCode::FAILURE
        }
    }
}
