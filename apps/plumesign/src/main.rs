mod commands;

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use clap::Parser;
use commands::{Cli, Commands};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug")).init();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Sign(args) => commands::sign::execute(args).await,
        Commands::MachO(args) => commands::macho::execute(args).await,
        Commands::Account(args) => commands::account::execute(args).await,
        Commands::Device(args) => commands::device::execute(args).await,
    };

    // Machine-readable lines (stdout, prefix ORQ:) for a calling application.
    if let Err(err) = &result {
        println!("ORQ:error {}", format!("{err:#}").replace('\n', " "));
    }
    result
}

pub fn get_data_path() -> PathBuf {
    // PLUMESIGN_DATA_DIR: own data folder (accounts, keys, anisette state), e.g. Orqestra's.
    if let Ok(dir) = env::var("PLUMESIGN_DATA_DIR") {
        if !dir.trim().is_empty() {
            let dir = PathBuf::from(dir);
            fs::create_dir_all(&dir).ok();
            return dir;
        }
    }
    let base = if cfg!(windows) {
        env::var("APPDATA").unwrap()
    } else {
        env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| {
            env::var("HOME").unwrap() + "/.config"
        })
    };

    let dir = Path::new(&base).join("PlumeImpactor");

    fs::create_dir_all(&dir).ok();

    dir
}
