#!/usr/bin/env bash
# DOCKER_HOST_OS and COMPOSE_CMD are assigned here and read by the sourced functions.
# shellcheck disable=SC2034
# Tests for the Docker Desktop overlay selection in install.sh and update.sh.
# Each script's functions are sourced on their own and driven with mocked docker,
# compose and findmnt commands in a scratch directory, so no real engine is
# touched. The same cases run against both scripts, which must stay identical.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
repo="$(pwd)"

extract_overlay(){
  awk '
    /^set_env\(\)\{/, /^}/
    /^DESKTOP_COMPOSE_FILE=/ { f=1 }
    f { print }
    f && /^seed_desktop_volumes\(\)\{/ { s=1 }
    s && /^}/ { exit }
  ' "$1"
}

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
check(){ [ "$2" = "$3" ] && ok_case "$1" || bad_case "$1 (expected '$3', got '$2')"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# ENGINE_OS answers `docker info`, FSTYPE answers findmnt, VOLUMES lists the
# named volumes that exist. Compose calls are recorded in $work/calls.
ENGINE_OS="" FSTYPE="" VOLUMES=""
docker(){
  case "$1" in
    info) printf '%s\n' "$ENGINE_OS" ;;
    volume) case " $VOLUMES " in *" $3 "*) return 0 ;; *) return 1 ;; esac ;;
  esac
}
findmnt(){ printf '%s\n' "$FSTYPE"; }
compose_mock(){
  case "$1" in
    config) printf 'name: artex\nservices:\n' ;;
    *) printf '%s\n' "$*" >> "$work/calls" ;;
  esac
}
COMPOSE_CMD=(compose_mock)

env_value(){ sed -n "s/^$1=//p" .env | tail -n 1; }

# fresh_env resets the scratch checkout: a minimal .env and no ./data or ./keys.
fresh_env(){
  rm -rf "$work/data" "$work/keys" "$work/calls"
  printf 'POSTGRES_PASSWORD=x\n' > "$work/.env"
  ENGINE_OS="Docker Engine - Community" FSTYPE="ext4" VOLUMES=""
  DOCKER_HOST_OS=Linux
}

run_suite(){
  local script="$1"
  printf '%s\n' "$script"
  eval "$(extract_overlay "$repo/$script")"
  die(){ printf '%s\n' "$*" >&2; exit 1; }
  ok(){ :; }
  warnings=""
  warn(){ warnings="$warnings $*"; }
  cd "$work" || exit 1

  # 1. Native Linux engine on a Linux filesystem: bind mounts work, .env unchanged.
  fresh_env
  use_desktop_overlay
  check "linux engine: overlay off" "$DESKTOP_OVERLAY" 0
  check "linux engine: COMPOSE_FILE not written" "$(env_value COMPOSE_FILE)" ""

  # 2. macOS, whatever the engine (Docker Desktop, OrbStack, Colima): overlay on.
  fresh_env
  DOCKER_HOST_OS=Darwin ENGINE_OS="OrbStack"
  use_desktop_overlay
  check "macos: overlay on" "$DESKTOP_OVERLAY" 1
  check "macos: COMPOSE_FILE written" "$(env_value COMPOSE_FILE)" "docker-compose.yml:docker-compose.desktop.yml"
  check "macos: COMPOSE_PATH_SEPARATOR written" "$(env_value COMPOSE_PATH_SEPARATOR)" ":"
  check "macos: other .env lines kept" "$(env_value POSTGRES_PASSWORD)" "x"

  # 3. A rerun leaves a single COMPOSE_FILE line.
  use_desktop_overlay
  check "rerun: one COMPOSE_FILE line" "$(grep -c '^COMPOSE_FILE=' .env)" 1

  # 4. Docker Desktop on Linux or WSL2 reports itself in `docker info`.
  fresh_env
  ENGINE_OS="Docker Desktop"
  use_desktop_overlay
  check "docker desktop on linux/wsl: overlay on" "$DESKTOP_OVERLAY" 1

  # 5. Docker Engine in WSL2 with the checkout on a Windows drive (9p).
  fresh_env
  FSTYPE="9p"
  use_desktop_overlay
  check "wsl engine on /mnt/c: overlay on" "$DESKTOP_OVERLAY" 1

  # 6. A COMPOSE_FILE the user set is kept; without the overlay on a host that
  #    needs it, the install warns instead of rewriting it.
  fresh_env
  DOCKER_HOST_OS=Darwin
  printf 'COMPOSE_FILE=docker-compose.yml:docker-compose.ghidra.yml\n' >> .env
  warnings=""
  use_desktop_overlay
  check "user COMPOSE_FILE kept" "$(env_value COMPOSE_FILE)" "docker-compose.yml:docker-compose.ghidra.yml"
  check "user COMPOSE_FILE without overlay: overlay off" "$DESKTOP_OVERLAY" 0
  case "$warnings" in
    *docker-compose.desktop.yml*) ok_case "user COMPOSE_FILE without overlay warns" ;;
    *) bad_case "user COMPOSE_FILE without overlay warns (got: $warnings)" ;;
  esac
  fresh_env
  ENGINE_OS="Docker Desktop"
  printf 'COMPOSE_FILE=docker-compose.ghcr.yml:docker-compose.desktop.yml\n' >> .env
  use_desktop_overlay
  check "user COMPOSE_FILE with overlay kept" "$(env_value COMPOSE_FILE)" "docker-compose.ghcr.yml:docker-compose.desktop.yml"
  check "user COMPOSE_FILE with overlay: overlay on" "$DESKTOP_OVERLAY" 1

  # 7. Fresh install: no ./keys or ./data, nothing to seed.
  fresh_env
  DESKTOP_OVERLAY=1
  ( seed_desktop_volumes )
  check "fresh install: nothing seeded" "$(cat calls 2>/dev/null)" ""

  # 8. An earlier bind-mount deployment is copied into new volumes before the first up.
  fresh_env
  DESKTOP_OVERLAY=1
  mkdir -p keys data/tasks && : > keys/secret.key
  ( seed_desktop_volumes )
  check "bind-mount deployment: keys and data seeded" "$(cat calls)" \
    "$(printf 'create artex\ncp ./keys/. artex:/app/keys\ncp ./data/. artex:/app/data')"

  # 9. Volumes that already exist are never overwritten.
  rm -f calls
  VOLUMES="artex_keys artex_data"
  ( seed_desktop_volumes )
  check "existing volumes: nothing seeded" "$(cat calls 2>/dev/null)" ""

  # 10. Overlay off: host directories stay in use, nothing copied.
  DESKTOP_OVERLAY=0 VOLUMES=""
  ( seed_desktop_volumes )
  check "overlay off: nothing seeded" "$(cat calls 2>/dev/null)" ""

  cd "$repo" || exit 1
}

for script in install.sh update.sh; do
  run_suite "$script"
done

# install.sh and update.sh must choose the overlay the same way, or an
# installation that works can break on its first update.
if diff <(extract_overlay install.sh) <(extract_overlay update.sh) >/dev/null; then
  ok_case "install.sh and update.sh overlay functions are identical"
else
  bad_case "install.sh and update.sh overlay functions are identical"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
