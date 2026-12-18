//! `ari-relay`: the relay program and the operator's few commands.
//!
//! ```text
//! ari-relay run <config.json>            serve until SIGINT or SIGTERM
//! ari-relay keygen <key_file>            a new relay key (never overwrites)
//! ari-relay code <label>                 a one-time registration code and its grant line
//! ari-relay release <config.json> <label>  let a label go from the key that holds it
//! ari-relay check <config.json>          validate the config and the key file
//! ari-relay usage <config.json>          bytes per host key and name, today and this month
//! ```

use std::path::Path;
use std::process::ExitCode;

use ari_relay::config::{encode_key, hex, load_key, write_new_key, Certificate, Config};
use ari_relay::{log, registry, Relay};
use ari_relay_proto::frame::valid_label;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

const USAGE: &str = "usage:
  ari-relay run <config.json>
  ari-relay keygen <key_file>
  ari-relay code <label>
  ari-relay release <config.json> <label>
  ari-relay check <config.json>
  ari-relay usage <config.json>";

#[tokio::main]
async fn main() -> ExitCode {
    // Every TLS connection on aws-lc-rs, post-quantum key exchange first (`cert::tls_provider`).
    ari_relay::cert::install_tls_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["run", config] => run(Path::new(config)).await,
        ["keygen", key_file] => keygen(Path::new(key_file)),
        ["code", label] => code(label),
        ["release", config, label] => release(Path::new(config), label),
        ["check", config] => check(Path::new(config)).await,
        ["usage", config] => usage(Path::new(config)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("ari-relay: {why}");
            ExitCode::FAILURE
        }
    }
}

async fn run(path: &Path) -> Result<(), String> {
    let checked = Config::load(path)?.check()?;
    let key = load_key(&checked.config.key_file).await?;
    let relay = Relay::start(checked, key).await?;
    stop_signal().await?;
    ari_relay::log!("relay: stopping");
    relay.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn stop_signal() -> Result<(), String> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).map_err(|e| format!("signals: {e}"))?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r.map_err(|e| format!("signals: {e}")),
        _ = term.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn stop_signal() -> Result<(), String> {
    tokio::signal::ctrl_c().await.map_err(|e| format!("signals: {e}"))
}

fn keygen(path: &Path) -> Result<(), String> {
    let key = write_new_key(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let public = encode_key(&key.public);
    println!("public key: {public}");
    println!("app setting (RELAY): <the relay's own name>:443#{public}");
    Ok(())
}

fn code(label: &str) -> Result<(), String> {
    if !valid_label(label) {
        return Err(format!("{label:?} is not a label ([a-z0-9-], 1–40 characters, no '-' at either end)"));
    }
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| format!("randomness: {e}"))?;
    let code = URL_SAFE_NO_PAD.encode(random);
    let hash = hex(&Sha256::digest(code.as_bytes()));
    println!("code (give it to the host's owner; it is shown only this once): {code}");
    println!("grant (add it to \"grants\" in the config and restart the relay):");
    println!("  {{ \"label\": \"{label}\", \"code_sha256\": \"{hash}\" }}");
    Ok(())
}

fn release(path: &Path, label: &str) -> Result<(), String> {
    let config = Config::load(path)?;
    if registry::release(&config.state_file, label)? {
        println!("released {label}: the next key with leave (a new code, or trust) may take it.");
        println!("a tunnel holding it now keeps it until it reconnects; restart the relay to end that at once.");
        Ok(())
    } else {
        Err(format!("{label} is not bound"))
    }
}

/// What the running relay flushed (every `limits.usage_flush_ms`): per host key and name.
fn usage(path: &Path) -> Result<(), String> {
    let checked = Config::load(path)?.check()?;
    let file = ari_relay::usage::read(&checked.usage_file)?;
    print!("{}", ari_relay::usage::report(&file, &checked.caps, log::unix_now()));
    Ok(())
}

async fn check(path: &Path) -> Result<(), String> {
    let checked = Config::load(path)?.check()?;
    let key = load_key(&checked.config.key_file).await?;
    let config = &checked.config;
    let bindings = registry::list(&config.state_file)?;
    println!("listen:        {}", config.listen);
    let certificate = match &config.certificate {
        Certificate::Acme { directory, dir, .. } => format!("by ACME from {directory}, kept in {}", dir.display()),
        Certificate::Files { chain, key } => format!("files {} and {}", chain.display(), key.display()),
    };
    println!("own name:      {} (certificate {certificate})", checked.name);
    if let Certificate::Acme { dir, .. } = &config.certificate {
        let at = |t: i64| log::timestamp(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t.max(0) as u64));
        match ari_relay::cert::read_status(dir) {
            None => println!("certificate:   none obtained yet (no {})", ari_relay::cert::status_file(dir).display()),
            Some(s) => {
                let now = log::unix_now() as i64;
                match s.not_after {
                    Some(end) if end > now => println!("certificate:   valid until {} ({} days left)", at(end), (end - now) / 86_400),
                    Some(end) => println!("certificate:   EXPIRED at {}", at(end)),
                    None => println!("certificate:   none in use"),
                }
                if let Some(next) = s.next_renewal {
                    println!("renewal:       next at {} ({})", at(next), s.basis.as_deref().unwrap_or("-"));
                }
                match (s.last_result.as_deref(), s.last_attempt) {
                    (Some("failed"), Some(t)) => println!("last renewal:  FAILED at {} ({} in a row): {}", at(t), s.failures, s.last_error.as_deref().unwrap_or("")),
                    (Some(result), Some(t)) => println!("last renewal:  {result} at {}", at(t)),
                    _ => println!("last renewal:  none yet"),
                }
            }
        }
    }
    println!("names:         *.{}", checked.suffix);
    println!("key file:      {} (private, public key {})", config.key_file.display(), encode_key(&key.public));
    println!("state file:    {} ({} labels bound)", config.state_file.display(), bindings.len());
    for (label, host, bound_at) in &bindings {
        println!("  {label} -> {host} since {}", log::timestamp(std::time::UNIX_EPOCH + std::time::Duration::from_secs(*bound_at)));
    }
    let grants: Vec<&str> = checked.grants.iter().map(|(l, _)| l.as_str()).collect();
    println!("grants:        {}", if grants.is_empty() { "none".to_string() } else { grants.join(", ") });
    println!("trusted hosts: {}", checked.trusted.len());
    if config.dev_trust_every_host {
        println!("               and every other host key (dev_trust_every_host: a local trial only)");
    }
    println!("app setting (RELAY): {}:{}#{}", checked.name, config.listen.port(), encode_key(&key.public));
    println!("limits:        {:?}", config.limits);
    let cap = |c: Option<u64>| c.map_or("none".to_string(), ari_relay::usage::size);
    println!("usage:         {} (monthly cap {} per host key, {} names per host key, {} keys of their own)", checked.usage_file.display(), cap(checked.caps.default), checked.names.default.map_or("any".to_string(), |n| n.to_string()), config.usage.hosts.len());
    println!("ok");
    Ok(())
}
