#!/usr/bin/env bash
# free signals: https://194-242-56-10.sslip.io/m/gh
# Deploys the latest SSH-signed hivedex GitHub release to this server's docker compose stack.
# Run by deploy/hivedex-update.timer. Settings (optional) in ~/hivedex-deploy/env:
#   HIVEDEX_COMPOSE_PROFILES=mm,buyback   compose profiles this server runs (used with --include-bots)
#   HIVEDEX_DIR=~/hivedex                 live compose directory (.env, secrets/, Caddyfile, mm-config untouched)
#   HIVEDEX_ALLOWED_SIGNERS=~/hivedex-deploy/allowed_signers  pinned SSH signer public keys (MUST live outside HIVEDEX_DIR)
#
# Security defaults:
#   1. Every tag MUST carry a valid SSH signature verified against HIVEDEX_ALLOWED_SIGNERS before checkout/build.
#   2. Unattended timer runs update `hivedexd` ONLY (which holds no private keys). Hot-key bots (`mm-bot`,
#      `buyback-bot`) are never restarted automatically; pass `--include-bots` manually after reviewing a release.
#
# A release that fails verification, build, or health checks is rolled back and not retried until
# ~/hivedex-deploy/failed-<tag> is deleted. Status: ~/hivedex-deploy/status, logs: journalctl --user -u hivedex-update.
set -euo pipefail

INCLUDE_BOTS=false
for arg in "$@"; do
  case "$arg" in
    --include-bots) INCLUDE_BOTS=true ;;
    -h|--help)
      echo "Usage: $0 [--include-bots]"
      echo "  default         Verify signed tag and update hivedexd only (hot-key bots untouched)."
      echo "  --include-bots  Verify signed tag and update hivedexd + configured HIVEDEX_COMPOSE_PROFILES."
      exit 0
      ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

REPO=${HIVEDEX_REPO:-CryptoGnome/hivedex}
LIVE=${HIVEDEX_DIR:-$HOME/hivedex}
WORK=${HIVEDEX_DEPLOY_DIR:-$HOME/hivedex-deploy}
PROFILES=${HIVEDEX_COMPOSE_PROFILES:-}
PROJECT=${HIVEDEX_COMPOSE_PROJECT:-hivedex}
HEALTH_TIMEOUT=${HIVEDEX_HEALTH_TIMEOUT_SECS:-1800}
ALLOWED_SIGNERS=${HIVEDEX_ALLOWED_SIGNERS:-$WORK/allowed_signers}

mkdir -p "$WORK" && chmod 700 "$WORK"
exec 9>"$WORK/lock"
flock -n 9 || { echo "another update is running"; exit 0; }

log() { echo "$(date -u +%FT%TZ) $*"; }
status() { log "$*"; echo "$(date -u +%FT%TZ) $*" > "$WORK/status"; }

# Fail closed if the pinned signer file is missing, empty, or inside the synced live directory.
if [[ ! -f $ALLOWED_SIGNERS ]] || ! grep -qE '^[[:space:]]*[^#[:space:]]' "$ALLOWED_SIGNERS"; then
  status "ABORT: missing or empty allowed_signers at $ALLOWED_SIGNERS (copy deploy/allowed_signers outside $LIVE)"
  exit 1
fi
real_live=$(realpath -m "$LIVE")
real_signers=$(realpath -m "$ALLOWED_SIGNERS")
if [[ $real_signers == "$real_live"/* ]]; then
  status "ABORT: HIVEDEX_ALLOWED_SIGNERS ($ALLOWED_SIGNERS) must live outside HIVEDEX_DIR ($LIVE)"
  exit 1
fi

compose() { (cd "$LIVE" && COMPOSE_PROFILES="$PROFILES" docker compose -p "$PROJECT" "$@"); }
compose_node_only() { (cd "$LIVE" && docker compose -p "$PROJECT" "$@"); }

sync_into_live() {
  rsync -a --delete --exclude=/target --exclude=/.env --exclude=/secrets \
    --exclude=/Caddyfile --exclude=/mm-config --exclude=/docker-compose.override.yml \
    --exclude=/.deployed-version --exclude=/.deployed-bots-version "$1"/ "$LIVE"/
}

deploy_stack() {
  if [[ $INCLUDE_BOTS == true ]]; then
    compose build && compose up -d --remove-orphans
  else
    # Update hivedexd only; omit --remove-orphans so already-running mm-bot / buyback-bot stay untouched.
    compose_node_only build hivedexd && compose_node_only up -d --no-deps hivedexd
  fi
}

all_healthy() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT)) bad restarting_since=0
  while ((SECONDS < deadline)); do
    if [[ $INCLUDE_BOTS == true ]]; then
      bad=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
        --format '{{.Names}} {{.State}} {{.Status}}' | grep -v ' running .*(healthy)' | grep -v 'caddy' || true)
    else
      bad=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
        --filter "label=com.docker.compose.service=hivedexd" \
        --format '{{.Names}} {{.State}} {{.Status}}' | grep -v ' running .*(healthy)' || true)
    fi
    [[ -z $bad ]] && return 0
    if grep -q ' restarting ' <<<"$bad"; then
      ((restarting_since)) || restarting_since=$SECONDS
      if ((SECONDS - restarting_since >= 120)); then
        log "crash loop: $bad"
        return 1
      fi
    else
      restarting_since=0
    fi
    sleep 15
  done
  log "not healthy after ${HEALTH_TIMEOUT}s: $bad"
  return 1
}

tag=$(curl -fsS --max-time 20 -H 'Accept: application/vnd.github+json' \
  "https://api.github.com/repos/$REPO/releases/latest" | jq -r .tag_name)
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { log "unexpected latest release tag '$tag'"; exit 1; }

current=$(cat "$LIVE/.deployed-version" 2>/dev/null || echo none)
current_bots=$(cat "$LIVE/.deployed-bots-version" 2>/dev/null || echo none)
if [[ $INCLUDE_BOTS == true ]]; then
  [[ $tag == "$current" && $tag == "$current_bots" ]] && exit 0
else
  [[ $tag == "$current" ]] && exit 0
fi
if [[ -e $WORK/failed-$tag ]]; then exit 0; fi

mode=$([[ $INCLUDE_BOTS == true ]] && echo "node+bots" || echo "node-only")
status "verifying and deploying $tag ($mode; was node=$current bots=$current_bots)"

src="$WORK/src-$tag"
rm -rf "$src" && mkdir -p "$src"
git init -q "$src"
if ! git -C "$src" fetch --quiet --depth 1 "https://github.com/$REPO.git" "refs/tags/$tag:refs/tags/$tag"; then
  rm -rf "$src"
  status "FAILED $tag: could not fetch git tag"
  exit 1
fi
if ! git -C "$src" -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$ALLOWED_SIGNERS" verify-tag "$tag"; then
  rm -rf "$src"
  touch "$WORK/failed-$tag"
  status "REJECTED $tag: SSH tag signature verification failed against $ALLOWED_SIGNERS"
  exit 1
fi
git -C "$src" checkout --quiet --detach "refs/tags/$tag"
rm -rf "$src/.git"

if ! grep -q "^version = \"${tag#v}\"" "$src/Cargo.toml"; then
  rm -rf "$src"
  touch "$WORK/failed-$tag"; status "FAILED $tag: Cargo.toml version does not match"; exit 1
fi

rsync -a --delete --exclude=/target --exclude=/.env --exclude=/secrets "$LIVE"/ "$WORK/previous"/
sync_into_live "$src"
if deploy_stack && all_healthy; then
  echo "$tag" > "$LIVE/.deployed-version"
  if [[ $INCLUDE_BOTS == true ]]; then
    echo "$tag" > "$LIVE/.deployed-bots-version"
    status "deployed $tag (node+bots)"
  else
    status "deployed $tag (hivedexd only; bots untouched — run with --include-bots after reviewing)"
  fi
  rm -rf "$src"
  # Reclaim old BuildKit layers after a clean deploy while keeping ~3 GB of warm Rust cache.
  docker builder prune --reserved-space 3gb -f >/dev/null 2>&1 \
    || docker builder prune --keep-storage 3gb -f >/dev/null 2>&1 \
    || true
  exit 0
fi

touch "$WORK/failed-$tag"
status "FAILED $tag: rolling back to $current"
rsync -a --delete --exclude=/target --exclude=/.env --exclude=/secrets "$WORK/previous"/ "$LIVE"/
if deploy_stack && all_healthy; then
  status "FAILED $tag: rolled back to $current"
else
  status "FAILED $tag: ROLLBACK TO $current ALSO FAILED, check the server"
fi
exit 1
