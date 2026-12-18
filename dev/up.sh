#!/usr/bin/env bash
# Brings the local relay trial up in Docker (README.md): builds the relay's image, makes its key
# and registration codes the first time (kept in the ari-relay-dev-data volume and in .local/, both
# owner-only), writes the config, starts the relay with Pebble, waits for the relay's own
# certificate, and writes .local/app.env: what points an Ari Deck debug build at this relay.
#
#   dev/up.sh                       host port 443 (loopback only)
#   ARI_RELAY_DEV_PORT=8443 dev/up.sh
#   dev/up.sh trust <host key>      lets that Ari Deck's relay key take any name, then restarts
#   dev/up.sh trust-last            the same for the last host the relay refused (relay_not_allowed)
#
# By default this trial trusts EVERY host key (`dev_trust_every_host`, which the relay accepts only for
# names under .localhost): an Ari Deck can allow External access here without a terminal step. A real relay
# never does this. ARI_RELAY_DEV_TRUST_EVERY_HOST=0 dev/up.sh asks for trusted keys or codes, as a
# real relay does.
#
#   dev/up.sh lan <this Mac's address>   also publishes the relay on that one address, port 8443 (a VM bridged
#                                         to the same network, another computer); every-host trust is
#                                         then off — only `trust`ed keys and codes, as a real relay
#   dev/up.sh lan off               back to this Mac only
#   dev/up.sh fresh <label>...      frees those names and gives them new codes, then restarts
#
# Dev names only, never compiled in: the relay is relay.localhost, services are <label>.deck.localhost
# (a browser on this Mac takes *.localhost to 127.0.0.1 without a hosts entry).
set -euo pipefail

DEV="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL="$DEV/.local"
NAME="relay.localhost"
SUFFIX="deck.localhost"
PORT="${ARI_RELAY_DEV_PORT:-443}"
LABELS="${ARI_RELAY_DEV_LABELS:-probe-web probe-share}"
case "${ARI_RELAY_DEV_TRUST_EVERY_HOST:-1}" in 0) EVERY=false ;; *) EVERY=true ;; esac
LAN_FILE="$LOCAL/lan.txt"
LAN_COMPOSE="$LOCAL/compose.lan.yaml"
# OrbStack stops answering on 127.0.0.1:443 when the same host port is also published on another
# address: the LAN address gets its own port.
LAN_PORT="${ARI_RELAY_DEV_LAN_PORT:-8443}"
compose() {
  if [ -s "$LAN_COMPOSE" ]; then docker compose -f "$DEV/compose.yaml" -f "$LAN_COMPOSE" "$@"
  else docker compose -f "$DEV/compose.yaml" "$@"; fi
}
# The relay's own commands (keygen, code, check, release), in a throwaway container of the same
# image with the same volume and no network: `compose run` would take the relay's fixed address.
relay() { docker run --rm -i --network none --name "ari-relay-dev-cmd-$$" -v ari-relay-dev-data:/data -v "$LOCAL/etc:/etc/ari-relay:ro" ari-relay-dev/relay:local "$@"; }
say() { echo "ari-relay-dev: $*"; }

mkdir -p "$LOCAL/etc" && chmod 700 "$LOCAL"
touch "$LOCAL/trusted.txt"

if [ "${1:-}" = "lan" ]; then
  address="${2:?usage: up.sh lan <an address of this Mac> | off}"
  if [ "$address" = "off" ]; then
    command rm -f "$LAN_FILE" "$LAN_COMPOSE"
    say "the relay is back on 127.0.0.1 only"
    docker compose -f "$DEV/compose.yaml" up -d --force-recreate relay >/dev/null 2>&1 || true
  else
    [[ "$address" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$address" != "0.0.0.0" ] ||
      { say "one IPv4 address of this Mac, not $address"; exit 1; }
    ifconfig | grep -q "inet $address " || { say "$address is not an address of this Mac"; exit 1; }
    [ "${ARI_RELAY_DEV_TRUST_EVERY_HOST:-}" = "1" ] && { say "refused: a relay that trusts every host key is never published beyond this Mac"; exit 1; }
    echo "$address" >"$LAN_FILE"
    command rm -f "$LAN_COMPOSE"
    say "the relay will be on $address:$LAN_PORT too, once it trusts only its trusted keys and codes"
  fi
fi

if [ "${1:-}" = "trust-last" ]; then
  key="$(compose logs --no-log-prefix relay 2>/dev/null | sed -n 's/.*tunnel [0-9]* from host \([A-Za-z0-9_-]\{43\}\): .*relay_not_allowed.*/\1/p' | tail -1)"
  [ -n "$key" ] || { say "the relay has refused no host yet: turn External access on in the app first"; exit 1; }
  set -- trust "$key"
fi
if [ "${1:-}" = "trust" ]; then
  key="${2:?usage: up.sh trust <host key>}"
  [[ "$key" =~ ^[A-Za-z0-9_-]{43}$ ]] || { say "not a key (43 characters of base64url): $key"; exit 1; }
  grep -qx "$key" "$LOCAL/trusted.txt" || echo "$key" >>"$LOCAL/trusted.txt"
  say "trusting that host key; restarting the relay"
fi

# Pebble's own HTTPS root (its directory's certificate), out of its image: the relay and the app
# trust it for the directory only.
if [ ! -s "$LOCAL/etc/pebble.minica.pem" ]; then
  docker rm -f ari-relay-dev-peek >/dev/null 2>&1 || true
  docker create --name ari-relay-dev-peek ghcr.io/letsencrypt/pebble:latest >/dev/null
  docker cp -q ari-relay-dev-peek:/test/certs/pebble.minica.pem "$LOCAL/etc/pebble.minica.pem"
  docker rm ari-relay-dev-peek >/dev/null
fi

if [ "${1:-}" = "fresh" ]; then
  shift
  compose stop relay >/dev/null 2>&1 || true
  for label in "$@"; do
    relay release /etc/ari-relay/config.json "$label" >/dev/null 2>&1 || true
    for f in codes.txt grants.txt; do
      [ -f "$LOCAL/$f" ] && { grep -v "^$label \|\"label\": \"$label\"" "$LOCAL/$f" >"$LOCAL/$f.new" || true; command mv -f "$LOCAL/$f.new" "$LOCAL/$f"; chmod 600 "$LOCAL/$f"; }
    done
  done
  say "freed $*: new codes follow"
fi

say "building the relay image"
compose build -q relay
# Compose makes the network and the volume (so `down -v` takes them away again), not `docker run`.
compose create relay >/dev/null 2>&1

# The relay's key, once (never overwritten); a code per label, once — shown only in .local/codes.txt.
if [ ! -s "$LOCAL/public.txt" ]; then
  if relay keygen /data/key.json >"$LOCAL/keygen.txt" 2>&1; then
    sed -n 's/^public key: //p' "$LOCAL/keygen.txt" >"$LOCAL/public.txt"
  else
    say "the volume already holds a key, but .local/public.txt is gone: remove both and start again"
    say "  docker compose -f $DEV/compose.yaml down -v && rm -rf $LOCAL"
    exit 1
  fi
fi
touch "$LOCAL/codes.txt" "$LOCAL/grants.txt" && chmod 600 "$LOCAL/codes.txt" "$LOCAL/grants.txt"
(umask 077; for label in $LABELS; do
    grep -q "^$label " "$LOCAL/codes.txt" && continue
    out="$(relay code "$label")"
    code="$(sed -n 's/^code (.*): //p' <<<"$out")"
    grant="$(sed -n 's/^  \({ "label".*}\)$/\1/p' <<<"$out")"
    echo "$label $code" >>"$LOCAL/codes.txt"
    echo "$grant" >>"$LOCAL/grants.txt"
  done)

# Published beyond this Mac: never every host.
[ -s "$LAN_FILE" ] && EVERY=false
before="$(cat "$LOCAL/etc/config.json" 2>/dev/null | shasum || true)"
grants="$(paste -sd, "$LOCAL/grants.txt")"
trusted="$(sed 's/.*/"&"/' "$LOCAL/trusted.txt" | paste -sd, -)"
cat >"$LOCAL/etc/config.json.new" <<EOF
{
  "listen": "0.0.0.0:443",
  "name": "$NAME",
  "suffix": "$SUFFIX",
  "certificate": { "acme": { "directory": "https://pebble:14000/dir", "ca": "/etc/ari-relay/pebble.minica.pem", "dir": "/data/acme" } },
  "key_file": "/data/key.json",
  "state_file": "/data/state.json",
  "grants": [ $grants ],
  "trusted_hosts": [ $trusted ],
  "dev_trust_every_host": $EVERY,
  "limits": { "pending_per_ip": 16 }
}
EOF
chmod 644 "$LOCAL/etc/config.json.new" && command mv -f "$LOCAL/etc/config.json.new" "$LOCAL/etc/config.json"
relay check /etc/ari-relay/config.json >"$LOCAL/check.txt" || { cat "$LOCAL/check.txt"; exit 1; }

say "starting (host port $PORT)"
ARI_RELAY_DEV_PORT="$PORT" compose up -d
# A relay container from an older build of the image is made again from the new one.
built="$(docker image inspect ari-relay-dev/relay:local --format '{{.Id}}')"
running="$(docker inspect ari-relay-dev-relay --format '{{.Image}}' 2>/dev/null || true)"
[ "$built" = "$running" ] || ARI_RELAY_DEV_PORT="$PORT" compose up -d --force-recreate relay
# A changed config (a trusted key, new codes) is read when the relay starts.
[ "$before" = "$(shasum <"$LOCAL/etc/config.json")" ] || compose restart relay >/dev/null
compose start relay >/dev/null

# Pebble's issuing root, for the app to trust the relay's own name and a browser the services'.
# Pebble keeps nothing: each time its container starts (a restart of Docker or the Mac) it has a new
# root and forgets every account. A relay certificate from before then is cleared and issued again;
# the app must be started again too (it reads the root when it starts).
root() {
  curl -sf --cacert "$LOCAL/etc/pebble.minica.pem" https://localhost:15000/roots/0 >"$LOCAL/pebble-root.pem.new" &&
    command mv -f "$LOCAL/pebble-root.pem.new" "$LOCAL/pebble-root.pem"
}
cleared=""
ok=""
for _ in $(seq 120); do
  if root; then
    served="$(echo | openssl s_client -connect "127.0.0.1:$PORT" -servername "$NAME" -CAfile "$LOCAL/pebble-root.pem" 2>/dev/null || true)"
    issuer="$(openssl x509 -noout -issuer 2>/dev/null <<<"$served" || true)"
    # s_client says "0 (ok)" also when no certificate came at all: a Pebble issuer must be there.
    if [[ "$issuer" == *Pebble* ]] && grep -q 'Verify return code: 0 (ok)' <<<"$served"; then ok=1; break; fi
    if [ -z "$cleared" ] && [[ "$issuer" == *Pebble* ]]; then
      say "the relay's certificate is from a Pebble that has since started again: issuing a new one"
      compose stop relay >/dev/null
      docker run --rm --network none --user 65532:65532 -v ari-relay-dev-data:/data rust:1-bookworm rm -rf /data/acme
      compose start relay >/dev/null
      cleared=1
    fi
  fi
  sleep 0.5
done
[ -n "$ok" ] || { say "the relay's own certificate is not there yet"; compose logs relay | tail -20; exit 1; }
say "the relay's own certificate: $issuer"

public="$(cat "$LOCAL/public.txt")"
cat >"$LOCAL/app.env" <<EOF
# Points an Ari Deck debug build at the local relay trial. Debug builds only.
export ARIDECK_RELAY='$NAME:$PORT#$public'
export ARIDECK_RELAY_CONNECT='127.0.0.1:$PORT'
export ARIDECK_RELAY_CA='$LOCAL/pebble-root.pem'
export ARIDECK_RELAY_SUFFIX='$SUFFIX'
export ARIDECK_ACME_DIRECTORY='https://localhost:14000/dir'
export ARIDECK_ACME_CA='$LOCAL/etc/pebble.minica.pem'
EOF
say "up. App settings: $LOCAL/app.env; codes: $LOCAL/codes.txt (secret)"
if [ -s "$LAN_FILE" ]; then
  # Only a relay already running without every-host trust is published beyond this Mac.
  grep -q '"dev_trust_every_host": false' "$LOCAL/etc/config.json" || { say "refused: the relay still trusts every host key"; exit 1; }
  if [ ! -s "$LAN_COMPOSE" ]; then
    printf 'services:\n  relay:\n    ports:\n      - "%s:%s:443"\n' "$(cat "$LAN_FILE")" "$LAN_PORT" >"$LAN_COMPOSE"
    compose up -d relay >/dev/null 2>&1
  fi
  say "also on $(cat "$LAN_FILE"):$LAN_PORT: trusted keys and codes only"
fi
compose ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'
