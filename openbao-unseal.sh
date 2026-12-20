#!/usr/bin/env bash
# openbao-unseal – unseal OpenBao pods through a kubectl port-forward per pod.
#
# - TLS is verified: curl talks to the pod under its in-cluster name
#   (openbao-N.openbao-internal.<ns>.svc.cluster.local, a SAN of the pod
#   certificate) and is routed to the local port-forward with --connect-to.
# - Unseal keys go to curl on stdin, never on a command line, never to disk.
# - The key threshold is read from the pod, not assumed.
# - A failure on one pod does not stop the others.
# Runs with the bash 3.2 that ships with macOS.
set -euo pipefail
umask 077

# ---------------------------------------------------------------------------
# Defaults (override via environment or options)
# ---------------------------------------------------------------------------
NAMESPACE="${OPENBAO_NAMESPACE:-openbao}"
SELECTOR="${OPENBAO_SELECTOR:-app.kubernetes.io/name=openbao,component=server}"
INTERNAL_SVC="${OPENBAO_INTERNAL_SVC:-openbao-internal}"
IDENTITY="${OPENBAO_UNSEAL_IDENTITY:-$HOME/.age/openbao-identity.age}"
KEYS_FILE="${OPENBAO_UNSEAL_KEYS:-$HOME/.openbao/unseal-keys.age}"
CACERT="${OPENBAO_UNSEAL_CACERT:-}"
TIMEOUT="${OPENBAO_UNSEAL_TIMEOUT:-10}"
MODE=unseal   # unseal | status

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
if [[ -t 2 ]]; then R=$'\033[31m' G=$'\033[32m' Y=$'\033[33m' B=$'\033[1m' N=$'\033[0m'; else R='' G='' Y='' B='' N=''; fi
info() { printf '%s\n' "$*" >&2; }
ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*" >&2; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*" >&2; }
fail() { printf '%s✗%s %s\n' "$R" "$N" "$*" >&2; }
die()  { fail "$*"; exit 2; }

usage() {
  cat >&2 <<EOF
Usage: $(basename "$0") [options] [POD ...]

Unseals the given OpenBao pods (default: all pods matching
"$SELECTOR" in namespace "$NAMESPACE").

Options:
  -s, --status         Only show the seal status, decrypt nothing
  -i, --identity FILE  age identity (default: $IDENTITY)
  -k, --keys FILE      age-encrypted unseal keys (default: $KEYS_FILE)
      --cacert FILE    CA that signed the OpenBao certificate (default: system trust store)
  -n, --namespace NS   Namespace (default: $NAMESPACE)
  -t, --timeout SECS   Per-request timeout (default: $TIMEOUT)
  -h, --help           Show this help

Key file: age-encrypted, either one base64 unseal key per line or the JSON
from "bao operator init -format=json" (only unseal_keys_b64 is read).

Exit codes: 0 all pods unsealed, 1 at least one pod still sealed or
unreachable, 2 usage or setup error.
EOF
  exit "${1:-0}"
}

# ---------------------------------------------------------------------------
# Arguments and prerequisites
# ---------------------------------------------------------------------------
PODS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    -s|--status)    MODE=status; shift ;;
    -i|--identity)  IDENTITY=${2:?}; shift 2 ;;
    -k|--keys)      KEYS_FILE=${2:?}; shift 2 ;;
    --cacert)       CACERT=${2:?}; shift 2 ;;
    -n|--namespace) NAMESPACE=${2:?}; shift 2 ;;
    -t|--timeout)   TIMEOUT=${2:?}; shift 2 ;;
    -h|--help)      usage 0 ;;
    -*)             fail "Unknown option: $1"; usage 2 ;;
    *)              PODS+=("$1"); shift ;;
  esac
done
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] || die "Timeout must be a whole number of seconds"
for cmd in kubectl curl jq; do command -v "$cmd" >/dev/null || die "$cmd is not installed"; done
[[ $MODE == status ]] || command -v age >/dev/null || die "age is not installed"
[[ -z "$CACERT" || -r "$CACERT" ]] || die "CA file not readable: $CACERT"

CONTEXT=$(kubectl config current-context 2>/dev/null) || die "No current kubectl context"
info "${B}Context:${N} $CONTEXT  ${B}Namespace:${N} $NAMESPACE"

if [[ ${#PODS[@]} -eq 0 ]]; then
  # shellcheck disable=SC2207
  PODS=($(kubectl get pods -n "$NAMESPACE" -l "$SELECTOR" -o jsonpath='{.items[*].metadata.name}'))
  [[ ${#PODS[@]} -gt 0 ]] || die "No pods match $SELECTOR in $NAMESPACE"
fi

# ---------------------------------------------------------------------------
# Port-forward and HTTP helpers
# ---------------------------------------------------------------------------
PF_PID='' PF_LOG='' HOST='' PORT='' PLAIN='' s=''
KEYS=()

stop_forward() {
  if [[ -n "$PF_PID" ]]; then kill "$PF_PID" 2>/dev/null || true; wait "$PF_PID" 2>/dev/null || true; fi
  [[ -n "$PF_LOG" ]] && rm -f "$PF_LOG"
  PF_PID='' PF_LOG=''
}
cleanup() { stop_forward; KEYS=(); PLAIN=''; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

# Starts a port-forward to a random local port; sets HOST and PORT.
start_forward() {
  local pod=$1 i
  PF_LOG=$(mktemp)
  kubectl port-forward -n "$NAMESPACE" "pod/$pod" ":8200" >"$PF_LOG" 2>&1 &
  PF_PID=$!
  for ((i = 0; i < 50; i++)); do
    PORT=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$PF_LOG" | head -1)
    [[ -n "$PORT" ]] && break
    kill -0 "$PF_PID" 2>/dev/null || break
    sleep 0.1
  done
  if [[ -z "$PORT" ]]; then
    fail "$pod: port-forward failed: $(head -1 "$PF_LOG")"
    stop_forward
    return 1
  fi
  HOST="$pod.$INTERNAL_SVC.$NAMESPACE.svc.cluster.local"
}

# curl against the pod's in-cluster name, routed to the port-forward.
bao() {
  local path=$1; shift
  local opts=(--silent --show-error --fail-with-body --max-time "$TIMEOUT"
              --connect-to "$HOST:8200:127.0.0.1:$PORT")
  [[ -n "$CACERT" ]] && opts+=(--cacert "$CACERT")
  curl "${opts[@]}" "$@" "https://$HOST:8200/v1/sys/$path"
}

# POSTs a JSON body that is read from stdin (keeps keys out of argv).
bao_post() { bao "$1" -X POST -H 'Content-Type: application/json' --data-binary @-; }

# ---------------------------------------------------------------------------
# Status only
# ---------------------------------------------------------------------------
if [[ $MODE == status ]]; then
  rc=0
  printf '%s%-12s %-8s %-9s %s%s\n' "$B" POD SEALED PROGRESS VERSION "$N" >&2
  for pod in "${PODS[@]}"; do
    s=''
    if start_forward "$pod" && s=$(bao seal-status 2>&1); then
      [[ $(jq -r .sealed <<<"$s") == true ]] && rc=1
      printf '%-12s %-8s %-9s %s\n' "$pod" "$(jq -r .sealed <<<"$s")" \
        "$(jq -r '"\(.progress)/\(.t)"' <<<"$s")" "$(jq -r .version <<<"$s")" >&2
    else
      rc=1; printf '%-12s %sunreachable%s %s\n' "$pod" "$R" "$N" "$s" >&2
    fi
    stop_forward
  done
  exit $rc
fi

# ---------------------------------------------------------------------------
# Unseal
# ---------------------------------------------------------------------------
check_private() {
  local f=$1 perms
  [[ -f "$f" ]] || die "Not found: $f"
  perms=$(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f")
  if [[ $perms != 600 && $perms != 400 ]]; then
    warn "$f has permissions $perms, setting 600"
    chmod 600 "$f"
  fi
}

# Decrypts the key file once, on first need.
load_keys() {
  [[ ${#KEYS[@]} -gt 0 ]] && return 0
  check_private "$IDENTITY"
  check_private "$KEYS_FILE"
  info "Decrypting unseal keys (age may ask for the identity passphrase) …"
  PLAIN=$(age --decrypt --identity "$IDENTITY" "$KEYS_FILE") || die "Decryption failed"
  local line
  if jq -e . >/dev/null 2>&1 <<<"$PLAIN"; then
    if jq -e '.root_token? // empty' >/dev/null <<<"$PLAIN"; then
      warn "The key file also contains the root token. Re-encrypt only the unseal keys:"
      warn "  jq -r '.unseal_keys_b64[]' init.json | age -r <recipient> -o $KEYS_FILE"
    fi
    PLAIN=$(jq -r '.unseal_keys_b64[]' <<<"$PLAIN")
  fi
  while IFS= read -r line; do
    [[ -n "${line// /}" ]] && KEYS+=("$line")
  done <<<"$PLAIN"
  PLAIN=''
  [[ ${#KEYS[@]} -gt 0 ]] || die "No unseal keys found in $KEYS_FILE"
}

unseal_pod() {
  local pod=$1 s t progress resp i err
  s=$(bao seal-status 2>&1) || { fail "$pod: no answer: $s"; return 1; }
  if [[ $(jq -r .sealed <<<"$s") == false ]]; then ok "$pod is already unsealed"; return 0; fi
  t=$(jq -r .t <<<"$s"); progress=$(jq -r .progress <<<"$s")
  load_keys
  [[ ${#KEYS[@]} -ge $t ]] || { fail "$pod needs $t keys, the key file has ${#KEYS[@]}"; return 1; }
  info "$pod is sealed (threshold $t) – unsealing …"
  # An unfinished earlier attempt would reject keys it already has: start over.
  if [[ $progress -gt 0 ]]; then
    printf '{"reset":true}' | bao_post unseal >/dev/null || { fail "$pod: reset of the earlier attempt failed"; return 1; }
  fi
  for ((i = 0; i < t; i++)); do
    if ! resp=$(printf '{"key":"%s"}' "${KEYS[$i]}" | bao_post unseal 2>/dev/null); then
      err=$(jq -r '.errors[0]? // empty' <<<"$resp" 2>/dev/null || true)
      fail "$pod: key $((i + 1)) rejected${err:+: $err}"
      return 1
    fi
    if [[ $(jq -r .sealed <<<"$resp") == false ]]; then ok "$pod unsealed"; return 0; fi
  done
  fail "$pod is still sealed after $t keys"
  return 1
}

failed=0
for pod in "${PODS[@]}"; do
  if start_forward "$pod"; then
    unseal_pod "$pod" || failed=$((failed + 1))
    stop_forward
  else
    failed=$((failed + 1))
  fi
done

if [[ $failed -gt 0 ]]; then
  fail "$failed of ${#PODS[@]} pods are not unsealed"
  exit 1
fi
ok "All ${#PODS[@]} pods are unsealed"
