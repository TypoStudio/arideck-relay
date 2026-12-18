//! The tests' fake ACME CA as a program, for `scripts/relay-probe.sh`: a relay started with its
//! own certificate "by ACME" gets it from here, on loopback, never from a real CA.
//!
//! `cargo run --example fake_acme -- <validation host:port> <ca.der to write>` prints the directory
//! URL on its first line and serves until it is stopped.

#[path = "../tests/der_walk.rs"]
mod der_walk;
#[path = "../tests/fake_acme.rs"]
#[allow(dead_code, clippy::result_large_err)]
mod fake_acme;

use std::io::Write;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [validation, ca] = args.as_slice() else {
        eprintln!("usage: fake_acme <validation host:port> <ca.der to write>");
        std::process::exit(2);
    };
    let acme = fake_acme::FakeAcme::start(validation.parse().expect("host:port")).await;
    std::fs::write(ca, &acme.ca_der).expect("the CA file");
    println!("{}", acme.directory());
    std::io::stdout().flush().unwrap();
    std::future::pending::<()>().await;
}
