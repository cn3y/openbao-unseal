#!/usr/bin/env bash
# openbao-unseal – unseal OpenBao pods through a kubectl port-forward per pod.
#
# - Bound to one cluster: the kubectl context is mandatory and TLS is verified
#   against a pinned CA file only (not the system trust store). curl talks to the
#   pod under its in-cluster name (a SAN of the pod certificate) and is routed to
#   the local port-forward with --connect-to.
# - Key material never appears in argv, is never written to disk and never passes
#   through here-strings/here-docs (bash < 5.1 backs those with temp files).
# - curl ignores ~/.curlrc and proxies.
# - Fail closed on unsafe key files; refuses files that contain the root token.
# - An unseal attempt that is already in progress is only reset with --reset.
# - Optional audit log to syslog, without key material.
# Runs with the bash 3.2 that ships with macOS.
set -euo pipefail
umask 077

# ---------------------------------------------------------------------------
# Defaults (override via environment or options)
# ---------------------------------------------------------------------------
CONTEXT="${OPENBAO_UNSEAL_CONTEXT:-}"
CACERT="${OPENBAO_UNSEAL_CACERT:-}"
NAMESPACE="${OPENBAO_NAMESPACE:-openbao}"
SELECTOR="${OPENBAO_SELECTOR:-app.kubernetes.io/name=openbao,component=server}"
INTERNAL_SVC="${OPENBAO_INTERNAL_SVC:-openbao-internal}"
IDENTITY="${OPENBAO_UNSEAL_IDENTITY:-$HOME/.age/openbao-identity.age}"
KEYS_FILE="${OPENBAO_UNSEAL_KEYS:-$HOME/.openbao/unseal-keys.age}"
TIMEOUT="${OPENBAO_UNSEAL_TIMEOUT:-10}"
MODE=unseal   # unseal | status
RESET=false
AUDIT=false

# ---------------------------------------------------------------------------
# Output and audit
# ---------------------------------------------------------------------------
if [[ -t 2 ]]; then R=$'\033[31m' G=$'\033[32m' Y=$'\033[33m' B=$'\033[1m' N=$'\033[0m'; else R='' G='' Y='' B='' N=''; fi
info() { printf '%s\n' "$*" >&2; }
ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*" >&2; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*" >&2; }
fail() { printf '%s✗%s %s\n' "$R" "$N" "$*" >&2; }

# Audit records never contain key material: only who, where, which pod, result.
audit() {
  $AUDIT || return 0
  logger -t openbao-unseal -p auth.notice -- \
    "user=$(id -un) host=$(hostname -s) context=${CONTEXT:-?} namespace=$NAMESPACE $*" 2>/dev/null || true
}
die() { fail "$*"; audit "result=error reason=\"$*\""; exit 2; }

usage() {
  cat >&2 <<'EOF'
Usage: openbao-unseal.sh --context CTX --cacert FILE [options] [POD ...]

Unseals the given OpenBao pods (default: all pods matching the selector).

Required (or via environment):
      --context CTX    kubectl context of the target cluster   (OPENBAO_UNSEAL_CONTEXT)
      --cacert FILE    CA that signed the OpenBao certificate   (OPENBAO_UNSEAL_CACERT)

Options:
  -s, --status         Only show the seal status, decrypt nothing
      --reset          Reset an unseal attempt that is already in progress
      --audit          Write an audit record to syslog (no key material)
  -i, --identity FILE  age identity            (OPENBAO_UNSEAL_IDENTITY, ~/.age/openbao-identity.age)
  -k, --keys FILE      encrypted unseal keys   (OPENBAO_UNSEAL_KEYS, ~/.openbao/unseal-keys.age)
  -n, --namespace NS   namespace               (OPENBAO_NAMESPACE, openbao)
  -t, --timeout SECS   per-request timeout     (OPENBAO_UNSEAL_TIMEOUT, 10)
  -h, --help           show this help

Key file: age-encrypted, one base64 unseal key per line. The JSON from
"bao operator init" is accepted only if it does not contain the root token.

Exit codes: 0 all pods unsealed, 1 at least one pod still sealed or
unreachable, 2 usage, setup or safety error.
EOF
  exit "${1:-0}"
}

# ---------------------------------------------------------------------------
# Arguments and prerequisites
# ---------------------------------------------------------------------------
PODS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --context)      CONTEXT=${2:?}; shift 2 ;;
    --cacert)       CACERT=${2:?}; shift 2 ;;
    -s|--status)    MODE=status; shift ;;
    --reset)        RESET=true; shift ;;
    --audit)        AUDIT=true; shift ;;
    -i|--identity)  IDENTITY=${2:?}; shift 2 ;;
    -k|--keys)      KEYS_FILE=${2:?}; shift 2 ;;
    -n|--namespace) NAMESPACE=${2:?}; shift 2 ;;
    -t|--timeout)   TIMEOUT=${2:?}; shift 2 ;;
    -h|--help)      usage 0 ;;
    -*)             fail "Unknown option: $1"; usage 2 ;;
    *)              PODS+=("$1"); shift ;;
  esac
done
[[ -n "$CONTEXT" ]] || die "No kubectl context given (--context or OPENBAO_UNSEAL_CONTEXT)"
[[ -n "$CACERT" ]]  || die "No CA file given (--cacert or OPENBAO_UNSEAL_CACERT)"
[[ -f "$CACERT" && -r "$CACERT" ]] || die "CA file not readable: $CACERT"
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] || die "Timeout must be a whole number of seconds"
for cmd in kubectl curl jq; do command -v "$cmd" >/dev/null || die "$cmd is not installed"; done
[[ $MODE == status ]] || command -v age >/dev/null || die "age is not installed"
$AUDIT && { command -v logger >/dev/null || die "logger is not installed (needed for --audit)"; }

KUBECTL=(kubectl --context "$CONTEXT" -n "$NAMESPACE")
"${KUBECTL[@]}" get pods -l "$SELECTOR" -o name >/dev/null 2>&1 ||
  die "Cannot list pods in context '$CONTEXT', namespace '$NAMESPACE'"
info "${B}Context:${N} $CONTEXT  ${B}Namespace:${N} $NAMESPACE  ${B}CA:${N} $CACERT"

if [[ ${#PODS[@]} -eq 0 ]]; then
  # shellcheck disable=SC2207
  PODS=($("${KUBECTL[@]}" get pods -l "$SELECTOR" -o jsonpath='{.items[*].metadata.name}'))
  [[ ${#PODS[@]} -gt 0 ]] || die "No pods match $SELECTOR"
fi
for pod in "${PODS[@]}"; do
  [[ "$pod" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || die "Invalid pod name: $pod"
done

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
# (The log file holds kubectl's own output only, never key material.)
start_forward() {
  local pod=$1 i
  PF_LOG=$(mktemp)
  "${KUBECTL[@]}" port-forward "pod/$pod" ":8200" >"$PF_LOG" 2>&1 &
  PF_PID=$!
  PORT=''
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
# -q must come first: ignore ~/.curlrc. No proxy, only https, pinned CA.
bao() {
  local path=$1; shift
  curl -q --noproxy '*' --proto '=https' --tlsv1.2 --cacert "$CACERT" \
       --silent --show-error --fail-with-body --max-time "$TIMEOUT" \
       --connect-to "$HOST:8200:127.0.0.1:$PORT" \
       "$@" "https://$HOST:8200/v1/sys/$path"
}

# POSTs a JSON body read from stdin (keeps keys out of argv).
bao_post() { bao "$1" -X POST -H 'Content-Type: application/json' --data-binary @-; }

# JSON field of a (non-secret) API response.
field() { printf '%s' "$1" | jq -r "$2"; }

# ---------------------------------------------------------------------------
# Status only
# ---------------------------------------------------------------------------
if [[ $MODE == status ]]; then
  rc=0
  printf '%s%-12s %-8s %-9s %s%s\n' "$B" POD SEALED PROGRESS VERSION "$N" >&2
  for pod in "${PODS[@]}"; do
    s=''
    if start_forward "$pod" && s=$(bao seal-status 2>&1); then
      [[ $(field "$s" .sealed) == true ]] && rc=1
      printf '%-12s %-8s %-9s %s\n' "$pod" "$(field "$s" .sealed)" \
        "$(field "$s" '"\(.progress)/\(.t)"')" "$(field "$s" .version)" >&2
    else
      rc=1; printf '%-12s %sunreachable%s %s\n' "$pod" "$R" "$N" "$s" >&2
    fi
    stop_forward
  done
  exit $rc
fi

# ---------------------------------------------------------------------------
# Key file checks (fail closed)
# ---------------------------------------------------------------------------
file_owner() { stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"; }
file_perms() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

check_private() {
  local f=$1 dir perms
  [[ -e "$f" || -L "$f" ]] || die "Not found: $f"
  [[ ! -L "$f" ]] || die "$f is a symlink – refusing"
  [[ -f "$f" ]]   || die "$f is not a regular file – refusing"
  [[ $(file_owner "$f") == "$(id -u)" ]] || die "$f is not owned by $(id -un) – refusing"
  perms=$(file_perms "$f")
  [[ $perms == 600 || $perms == 400 ]] || die "$f has permissions $perms, expected 600 or 400 – refusing (chmod 600 '$f')"
  dir=$(dirname "$f")
  [[ ! -L "$dir" ]] || die "$dir is a symlink – refusing"
  [[ $(file_owner "$dir") == "$(id -u)" ]] || die "$dir is not owned by $(id -un) – refusing"
  perms=$(file_perms "$dir")
  (( (8#$perms & 8#022) == 0 )) || die "$dir is writable by group or others ($perms) – refusing (chmod 700 '$dir')"
}

# Decrypts the key file once, on first need. Key material stays in variables and
# pipes only; process substitution uses /dev/fd, not temp files.
load_keys() {
  [[ ${#KEYS[@]} -gt 0 ]] && return 0
  check_private "$IDENTITY"
  check_private "$KEYS_FILE"
  info "Decrypting unseal keys (age may ask for the identity passphrase) …"
  PLAIN=$(age --decrypt --identity "$IDENTITY" "$KEYS_FILE") || die "Decryption failed"
  if printf '%s' "$PLAIN" | jq -e 'type == "object"' >/dev/null 2>&1; then
    if printf '%s' "$PLAIN" | jq -e 'has("root_token")' >/dev/null; then
      PLAIN=''
      die "The key file contains the root token – refusing. Re-encrypt only the unseal keys:
    jq -r '.unseal_keys_b64[]' init.json | age -r <recipient> -o '$KEYS_FILE'"
    fi
    PLAIN=$(printf '%s' "$PLAIN" | jq -r '.unseal_keys_b64[]')
  fi
  local line
  while IFS= read -r line; do
    [[ -n "${line// /}" ]] && KEYS+=("$line")
  done < <(printf '%s\n' "$PLAIN")
  PLAIN=''
  [[ ${#KEYS[@]} -gt 0 ]] || die "No unseal keys found in $KEYS_FILE"
}

# ---------------------------------------------------------------------------
# Unseal
# ---------------------------------------------------------------------------
unseal_pod() {
  local pod=$1 t progress resp i err
  s=$(bao seal-status 2>&1) || { fail "$pod: no answer: $s"; return 1; }
  if [[ $(field "$s" .sealed) == false ]]; then ok "$pod is already unsealed"; return 0; fi
  t=$(field "$s" .t); progress=$(field "$s" .progress)
  if [[ $progress -gt 0 ]]; then
    if ! $RESET; then
      fail "$pod: an unseal attempt is already in progress ($progress/$t keys) – someone else may be unsealing."
      fail "  Not touching it. Re-run with --reset to discard that attempt."
      audit "pod=$pod result=refused reason=attempt-in-progress progress=$progress/$t"
      return 1
    fi
    warn "$pod: discarding the unseal attempt in progress ($progress/$t keys) as requested"
    printf '{"reset":true}' | bao_post unseal >/dev/null || { fail "$pod: reset failed"; return 1; }
    audit "pod=$pod action=reset progress=$progress/$t"
  fi
  load_keys
  [[ ${#KEYS[@]} -ge $t ]] || { fail "$pod needs $t keys, the key file has ${#KEYS[@]}"; return 1; }
  info "$pod is sealed (threshold $t) – unsealing …"
  for ((i = 0; i < t; i++)); do
    if ! resp=$(printf '{"key":"%s"}' "${KEYS[$i]}" | bao_post unseal 2>/dev/null); then
      err=$(field "$resp" '.errors[0]? // empty' 2>/dev/null || true)
      fail "$pod: key $((i + 1)) rejected${err:+: $err}"
      audit "pod=$pod result=failed reason=key-rejected"
      return 1
    fi
    if [[ $(field "$resp" .sealed) == false ]]; then
      ok "$pod unsealed"
      audit "pod=$pod result=unsealed"
      return 0
    fi
  done
  fail "$pod is still sealed after $t keys"
  audit "pod=$pod result=failed reason=still-sealed"
  return 1
}

audit "action=start pods=${PODS[*]}"
failed=0
for pod in "${PODS[@]}"; do
  if start_forward "$pod"; then
    unseal_pod "$pod" || failed=$((failed + 1))
    stop_forward
  else
    audit "pod=$pod result=failed reason=port-forward"
    failed=$((failed + 1))
  fi
done
cleanup

if [[ $failed -gt 0 ]]; then
  fail "$failed of ${#PODS[@]} pods are not unsealed"
  audit "action=end result=incomplete failed=$failed"
  exit 1
fi
ok "All ${#PODS[@]} pods are unsealed"
audit "action=end result=ok"
