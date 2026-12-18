# ari-relay — the Ari Deck relay

[Ari Deck](https://arideck.app) is a desktop app platform whose apps an AI agent builds. One Ari Deck
(a **host**) can serve a web service or share an app with people outside its own network; this relay
carries that traffic without being able to read it, so the host needs no open port and no VPN:

- **Web services**: a browser opens `https://<label>.<suffix>`; the relay routes it by the TLS server
  name (SNI) into the host's tunnel and never ends that TLS — the host holds the certificate, which it
  gets from Let's Encrypt itself (TLS-ALPN-01 through the relay).
- **Shared apps**: another Ari Deck (a **guest**) joins a host's app through the relay; the Noise
  channel between the two runs end to end inside a WebSocket on 443.
- A **label** (the name under the suffix) is bound to the first host key that registers it, with a
  **registration code** from the operator (`ari-relay code <label>`) or because the operator trusts
  that host key. The relay keeps no content: names, guest addresses, times and byte counts.

This repository is the relay's own Cargo workspace:

- `proto` — the wire both sides speak (frames, Noise, the WebSocket layer).
- `server` — the relay program `ari-relay` (`keygen`, `code`, `check`, `release`, `usage`, `run`).
- `acme` — the ACME client (TLS-ALPN-01), also used by the Ari Deck app.

```sh
cargo test --workspace
cargo build --release -p ari-relay
```

A Linux server can also be a host without the desktop app: `ari-deck-host`
(`curl -fsSL https://arideck.app/install.sh | sh`, see [TypoStudio/arideck](https://github.com/TypoStudio/arideck)).

## On a small Linux server (systemd)

Without Docker, as on a small VPS with 0.5 GB of memory:

1. Build for the server's architecture: `docker buildx build --platform linux/amd64 --target build -t ari-relay-build:amd64 --load .`, then copy `/ari-relay` out of that image (`docker run --rm -v "$PWD":/out ari-relay-build:amd64 install -m 0755 /ari-relay /out/`). It needs glibc 2.36 or newer (Ubuntu 24.04 has 2.39).
2. On the server: `sudo install -m 0755 ari-relay /usr/local/bin/`, a system user `ari-relay` with no shell, `/etc/ari-relay` owned by it, 0700.
3. `sudo -u ari-relay ari-relay keygen /etc/ari-relay/key.json` — the key is made on the server and never leaves it.
4. `/etc/ari-relay/config.json` (0600). Try Let's Encrypt's staging CA first, in its own folder, then remove those two lines:
   `"certificate": { "acme": { "directory": "https://acme-staging-v02.api.letsencrypt.org/directory", "dir": "acme-staging" } }`.
5. `deploy/ari-relay.service` into `/etc/systemd/system/`, `daemon-reload`, `enable --now ari-relay`.
6. `sudo -u ari-relay ari-relay check /etc/ari-relay/config.json` shows the certificate's days left, the next renewal and the last result (from `acme/status.json`); `journalctl -u ari-relay` has a `WARNING` line for each failed renewal and `ERROR` when fewer than 7 days are left or there is none.

The relay renews its certificate itself: when Let's Encrypt's renewal information (ARI) says, or at about two-thirds of its lifetime — Let's Encrypt shortens its certificates (90 days, 64 from 2027-02, 45 from 2028-02), so there is no fixed "days before expiry". A failure is retried after 10 minutes, doubling up to 6 hours, while the certificate in use stays in use.

### Names the operator keeps

When the relay's own name and the services share one domain (e.g. relay `relay.arideck.app`, services `<label>.arideck.app`), the relay's own label (`relay`) is no host's by itself, and `"reserved_labels"` in the config keeps more for the operator's own site, e.g. `["www", "store", "api", "docs", "help", "status", "admin", "app", "apps", "download", "update", "login", "account", "id", "mail", "cdn", "static", "blog", "support", "dev", "staging"]`. A host asking for one is refused (`CHECK` answers taken). A label already bound before it was reserved keeps its binding. Their DNS records, set on their own, win over the `*` record.

If the DNS is on Cloudflare, the `*` and the relay's own records must be **DNS only** (grey cloud): Cloudflare's proxy would end the TLS, which breaks both the unread pass-through and TLS-ALPN-01.

### Transfer per host key

The relay counts the bytes each name's guests move (both ways, web and share) and keeps them per host key, name and UTC day in `usage.json` beside the state file (no content, no guest address; written every `limits.usage_flush_ms`, 60 s, and when it stops; days older than 62 are folded into their month, months older than 24 dropped). `sudo -u ari-relay ari-relay usage /etc/ari-relay/config.json` prints each key's month against its cap and each name's month and today.

A host key's guests may move `usage.monthly_cap_gb` (default 10, decimal GB, all its names together) per UTC calendar month. Over it, the relay takes no new guest for that key's names until the 1st of the next month (UTC) — a browser gets a TLS alert, a share guest is told why (`join_status::QUOTA`); guests already in stay and the host's tunnel stays up. A key holds at most `usage.names_per_host` names (default 10). Per key, in the config:

```json
"usage": { "monthly_cap_gb": 10, "names_per_host": 10,
           "hosts": { "<host key>": { "monthly_cap_gb": 0, "names": 30 } } }
```

0 is no cap (or no limit). A change takes effect when the relay restarts.

## Docker image

`Dockerfile` builds `ari-relay` for Linux inside the image and runs it from a distroless image as
the `nonroot` user. The config is read from `/etc/ari-relay/config.json` (mount it read-only); the
key, the state file and the ACME files belong in the `/data` volume, which the image gives to that
user with mode 0700 (the relay writes its files 0600).

```sh
docker build -t ari-relay .
docker run --rm -v relay-data:/data ari-relay keygen /data/key.json
docker run -d -p 443:443 -v relay-data:/data -v /etc/ari-relay:/etc/ari-relay:ro ari-relay
```

On a real server, check that the relay sees guests' own addresses: its limits per address count
them. Docker's port publishing keeps them on a plain Linux host; through a proxy or NAT in front
(Docker Desktop, OrbStack) every guest has the same address. `network_mode: host` avoids it.

## A local trial in Docker (`dev/`)

The relay, Pebble (Let's Encrypt's test CA) and Pebble's test DNS, which answers every name with the
relay's address. The relay's own certificate and the hosts' service certificates are issued through
the real TLS-ALPN-01 path; nothing reaches the internet. Every container, the network and the volume
are named `ari-relay-dev*`; ports are bound to 127.0.0.1 only.

| | |
|---|---|
| relay | `127.0.0.1:443` (`ARI_RELAY_DEV_PORT=8443 dev/up.sh` for another port) |
| Pebble | `https://localhost:14000/dir` (directory), `:15000` (its roots) |
| names | the relay `relay.localhost`, services `<label>.deck.localhost` — dev names, not compiled in |

```sh
dev/up.sh                    # builds, makes the key and codes once, starts, waits for the certificate
dev/up.sh trust <host key>   # an Ari Deck's relay key (shown in its External access settings) may take any name
dev/up.sh trust-last         # the same for the last host the relay refused (relay_not_allowed)
docker compose -f dev/compose.yaml ps
docker compose -f dev/compose.yaml down        # stop and remove the containers and the network
docker compose -f dev/compose.yaml down -v     # …and the volume (key, bindings, certificate)
```

This trial trusts **every** host key (`"dev_trust_every_host": true` in its config), so an Ari Deck
can turn External access on with no step here; a name already bound still stays with its key. The relay
accepts that setting only when its own name and the suffix are under `.localhost` — never use it on a
relay others can reach. `ARI_RELAY_DEV_TRUST_EVERY_HOST=0 dev/up.sh` asks for a trusted key or a
code, as a real relay does (`trust`, `trust-last`).

`dev/up.sh lan <an address of this Mac>` also publishes the relay on that one address, port
8443 (OrbStack stops answering on 127.0.0.1:443 if the same host port is published twice), for a
VM bridged to the same network or another computer; every-host trust is then off (only `trust`ed
keys and codes) and `up.sh` refuses `ARI_RELAY_DEV_TRUST_EVERY_HOST=1` with it. `up.sh lan off`
takes it back to this Mac. A browser elsewhere still sends `*.localhost` to itself: in a Windows VM,
`netsh interface portproxy add v4tov4 listenaddress=127.0.0.1 listenport=443 connectaddress=<that
address> connectport=8443` (as administrator) carries it on; `netsh interface portproxy delete v4tov4
listenaddress=127.0.0.1 listenport=443` removes it. Check that a key it does not know is refused:
`LIVE_RELAY=… LIVE_RELAY_CONNECT=<address>:8443 LIVE_RELAY_CA=dev/.local/pebble-root.pem cargo test -p
ari-relay --test relay live -- --ignored` (`LIVE_RELAY` is `ARIDECK_RELAY` from `dev/.local/app.env`).

`dev/.local/` (not in git) holds the config, Pebble's roots, the registration codes (secret) and
`app.env`: the settings that point an Ari Deck **debug** build at this relay
(`ARIDECK_RELAY`, `_CONNECT`, `_CA`, `_SUFFIX`, `ARIDECK_ACME_DIRECTORY`, `ARIDECK_ACME_CA`).
Pebble keeps nothing: each time its container starts (Docker or the Mac restarted) it has a new root
and forgets every account. Run `dev/up.sh` again then: it sees the relay's certificate is from the old
root, clears it and has a new one issued; start the app again too (it reads the root when it starts).
After `down -v`, remove `dev/.local/` too (the key it describes is gone).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Copyright 2026 TypoStudio.
