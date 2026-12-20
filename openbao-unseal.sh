#!/usr/bin/env bash
# openbao-unseal – unseal OpenBao pods through a kubectl port-forward per pod.
#
# Everything that identifies the target lives in a profile
# (~/.config/openbao-unseal/<name>.conf): kubectl context, API server, namespace,
# CA file with its SHA-256, age identity, key file and cluster name. The script
# checks that they belong together before any key material is decrypted:
#   - the context must point at the profile's API server,
#   - the CA file must have the profile's SHA-256 (TLS trusts only this CA),
#   - the key file must carry the header "# cluster=<name>" of the profile.
#
# Other guarantees:
#   - Every API response is validated; anything unexpected is an error.
#   - Order: validate status -> check files -> decrypt and validate keys ->
#     check threshold -> reset (only with --reset) -> unseal.
#   - Keys are checked offline before anything happens on the cluster: real
#     base64 decoding, canonical encoding, share length (OpenBao: 33 bytes).
#   - Key material never appears in argv, is never written to disk and never
#     passes through here-strings/here-docs (bash < 5.1 backs those with temp files).
#   - curl ignores ~/.curlrc and proxies; https only.
#   - Fail closed on unsafe files; key files containing the root token are refused.
#   - --audit: syslog record for every outcome, without key material; if the
#     first record cannot be written the script stops.
# Runs with the bash 3.2 that ships with macOS.
set -euo pipefail
umask 077

PROFILE="${OPENBAO_UNSEAL_PROFILE:-default}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/openbao-unseal"
MODE=unseal   # unseal | status | check
CHECK_FILE=''
RESET=false
AUDIT=false
AUDIT_WARNED=false

# ---------------------------------------------------------------------------
# Output and audit
# ---------------------------------------------------------------------------
if [[ -t 2 ]]; then R=$'\033[31m' G=$'\033[32m' Y=$'\033[33m' B=$'\033[1m' N=$'\033[0m'; else R='' G='' Y='' B='' N=''; fi
info() { printf '%s\n' "$*" >&2; }
ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*" >&2; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*" >&2; }
fail() { printf '%s✗%s %s\n' "$R" "$N" "$*" >&2; }

# Audit records never contain key material: only who, where, which pod, result.
audit_write() {
  logger -t openbao-unseal -p auth.notice -- \
    "user=$(id -un) host=$(hostname -s) profile=$PROFILE context=${CONTEXT:-?} namespace=${NAMESPACE:-?} $*" 2>/dev/null
}
audit() {
  $AUDIT || return 0
  if ! audit_write "$@"; then
    $AUDIT_WARNED || warn "Writing the audit record failed – the audit trail is incomplete"
    AUDIT_WARNED=true
  fi
}
die() {
  fail "$1"
  audit "result=error reason=\"${1%%$'\n'*}\""
  exit 2
}

usage() {
  cat >&2 <<'EOF'
Usage: openbao-unseal.sh [--profile NAME] [options] [POD ...]

Unseals the OpenBao pods of the cluster described by the profile
(~/.config/openbao-unseal/NAME.conf, default "default").

Options:
  -p, --profile NAME   Profile to use (OPENBAO_UNSEAL_PROFILE)
  -s, --status         Only show the seal status, decrypt nothing
      --check-keys FILE
                       Only validate a key file offline (decrypt, header, base64,
                       share length, duplicates) and print the number of keys;
                       no cluster access
      --reset          Discard an unseal attempt that is already in progress
      --audit          Write audit records to syslog (no key material)
  -h, --help           Show this help

Profile (key=value, no shell syntax; ~ is expanded):
  cluster=homelab                  name; must match "# cluster=" in the key file
  context=homelab                  kubectl context
  api_server=https://192.168.20.10:6443
  namespace=openbao
  cacert=~/.openbao/ca.pem         CA of the OpenBao certificate
  cacert_sha256=<hex>              shasum -a 256 ~/.openbao/ca.pem
  identity=~/.age/openbao-identity.age
  keys=~/.openbao/unseal-keys.age
  # optional: selector=…, internal_svc=openbao-internal, timeout=10,
  #           share_bytes=33 (decoded length of one unseal key share)

Key file (age-encrypted): first line "# cluster=<name>", then one base64
unseal key per line.

Exit codes: 0 all pods unsealed, 1 at least one pod still sealed,
unreachable or answering unexpectedly, 2 usage, setup or safety error.
EOF
  exit "${1:-0}"
}

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------
PODS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    -p|--profile) PROFILE=${2:?}; shift 2 ;;
    -s|--status)  MODE=status; shift ;;
    --check-keys) MODE=check; CHECK_FILE=${2:?}; shift 2 ;;
    --reset)      RESET=true; shift ;;
    --audit)      AUDIT=true; shift ;;
    -h|--help)    usage 0 ;;
    -*)           fail "Unknown option: $1"; usage 2 ;;
    *)            PODS+=("$1"); shift ;;
  esac
done
[[ "$PROFILE" =~ ^[A-Za-z0-9._-]+$ ]] || die "Invalid profile name: $PROFILE"

# ---------------------------------------------------------------------------
# File safety (fail closed)
# ---------------------------------------------------------------------------
file_owner() { stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"; }
file_perms() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
sha256_of()  { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | awk '{print $1}'; }

# private: 600/400 required. public (CA file): must not be writable by others.
check_file() {
  local f=$1 kind=$2 dir perms
  [[ -e "$f" || -L "$f" ]] || die "Not found: $f"
  [[ ! -L "$f" ]] || die "$f is a symlink – refusing"
  [[ -f "$f" ]]   || die "$f is not a regular file – refusing"
  [[ $(file_owner "$f") == "$(id -u)" ]] || die "$f is not owned by $(id -un) – refusing"
  perms=$(file_perms "$f")
  if [[ $kind == private ]]; then
    [[ $perms == 600 || $perms == 400 ]] || die "$f has permissions $perms, expected 600 or 400 – refusing (chmod 600 '$f')"
  else
    (( (8#$perms & 8#022) == 0 )) || die "$f is writable by group or others ($perms) – refusing"
  fi
  dir=$(dirname "$f")
  [[ ! -L "$dir" ]] || die "$dir is a symlink – refusing"
  [[ $(file_owner "$dir") == "$(id -u)" ]] || die "$dir is not owned by $(id -un) – refusing"
  perms=$(file_perms "$dir")
  (( (8#$perms & 8#022) == 0 )) || die "$dir is writable by group or others ($perms) – refusing (chmod 700 '$dir')"
}

# ---------------------------------------------------------------------------
# Profile: parsed as key=value, never sourced
# ---------------------------------------------------------------------------
CLUSTER='' CONTEXT='' API_SERVER='' NAMESPACE='' CACERT='' CACERT_SHA256='' IDENTITY='' KEYS_FILE=''
SELECTOR='app.kubernetes.io/name=openbao,component=server' INTERNAL_SVC='openbao-internal' TIMEOUT=10
SHARE_BYTES=33   # OpenBao: 32-byte root key, Shamir share = 32 bytes + 1 byte x-coordinate
KEYS=() PLAIN=''

PROFILE_FILE="$CONFIG_DIR/$PROFILE.conf"
check_file "$PROFILE_FILE" private
while IFS= read -r line || [[ -n "$line" ]]; do
  line=${line%$'\r'}
  [[ -z "${line// /}" || "$line" == \#* ]] && continue
  [[ "$line" == *=* ]] || die "$PROFILE_FILE: not key=value: $line"
  k=${line%%=*}; v=${line#*=}
  k=${k// /}; v="${v#"${v%%[! ]*}"}"; v="${v%"${v##*[! ]}"}"
  [[ "$v" == "~/"* ]] && v="$HOME/${v#\~/}"
  case $k in
    cluster)       CLUSTER=$v ;;
    context)       CONTEXT=$v ;;
    api_server)    API_SERVER=$v ;;
    namespace)     NAMESPACE=$v ;;
    cacert)        CACERT=$v ;;
    cacert_sha256) CACERT_SHA256=$(printf '%s' "$v" | tr 'A-F' 'a-f') ;;
    identity)      IDENTITY=$v ;;
    keys)          KEYS_FILE=$v ;;
    selector)      SELECTOR=$v ;;
    internal_svc)  INTERNAL_SVC=$v ;;
    timeout)       TIMEOUT=$v ;;
    share_bytes)   SHARE_BYTES=$v ;;
    *)             die "$PROFILE_FILE: unknown key '$k'" ;;
  esac
done < "$PROFILE_FILE"
for req in CLUSTER CONTEXT API_SERVER NAMESPACE CACERT CACERT_SHA256 IDENTITY KEYS_FILE; do
  [[ -n "${!req}" ]] || die "$PROFILE_FILE: '$(printf '%s' "$req" | tr 'A-Z' 'a-z')' is missing"
done
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] || die "$PROFILE_FILE: timeout must be a whole number"
[[ "$SHARE_BYTES" =~ ^[0-9]+$ && $SHARE_BYTES -ge 2 ]] || die "$PROFILE_FILE: share_bytes must be a number >= 2"
[[ "$CACERT_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "$PROFILE_FILE: cacert_sha256 must be 64 hex characters"

# ---------------------------------------------------------------------------
# Keys: decrypt once, validate, bind to the cluster
# ---------------------------------------------------------------------------
# A share is valid if it decodes, re-encodes to exactly the same text (canonical
# base64) and has SHARE_BYTES bytes. Decoded bytes only travel through pipes.
valid_share() {
  local key=$1 len reenc
  len=$(printf '%s' "$key" | base64 --decode 2>/dev/null | wc -c | tr -d ' ') || return 1
  [[ "$len" == "$SHARE_BYTES" ]] || return 1
  reenc=$(printf '%s' "$key" | base64 --decode 2>/dev/null | base64 | tr -d '\n') || return 1
  [[ "$reenc" == "$key" ]]
}

load_keys() {
  [[ ${#KEYS[@]} -gt 0 ]] && return 0
  check_file "$IDENTITY" private
  check_file "$KEYS_FILE" private
  info "Decrypting unseal keys (age may ask for the identity passphrase) …"
  PLAIN=$(age --decrypt --identity "$IDENTITY" "$KEYS_FILE") || die "Decryption failed"
  if printf '%s' "$PLAIN" | jq -e 'type == "object"' >/dev/null 2>&1; then
    PLAIN=''
    die "$KEYS_FILE contains JSON (e.g. the init output, possibly with the root token) – refusing.
  Expected: first line '# cluster=$CLUSTER', then one unseal key per line."
  fi
  local line first=true header='' seen=' '
  while IFS= read -r line; do
    line=${line%$'\r'}
    [[ -z "${line// /}" ]] && continue
    if $first; then
      first=false
      [[ "$line" =~ ^#\ *cluster=([A-Za-z0-9._-]+)\ *$ ]] && { header=${BASH_REMATCH[1]}; continue; }
    fi
    [[ "$line" == \#* ]] && continue
    if [[ ! "$line" =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || ! valid_share "$line"; then
      KEYS=(); PLAIN=''
      die "$KEYS_FILE contains a line that is not a valid unseal key share (base64, $SHARE_BYTES bytes) – refusing"
    fi
    case $seen in *" $line "*) KEYS=(); PLAIN=''; die "$KEYS_FILE contains duplicate keys – refusing" ;; esac
    seen="$seen$line "
    KEYS+=("$line")
  done < <(printf '%s\n' "$PLAIN")
  PLAIN='' seen=''
  if [[ "$header" != "$CLUSTER" ]]; then
    KEYS=()
    die "$KEYS_FILE belongs to cluster '${header:-<no header>}', profile '$PROFILE' is cluster '$CLUSTER' – refusing"
  fi
  [[ ${#KEYS[@]} -gt 0 ]] || die "No unseal keys found in $KEYS_FILE"
}

# ---------------------------------------------------------------------------
# Offline key file check (no cluster access)
# ---------------------------------------------------------------------------
if [[ $MODE == check ]]; then
  command -v age >/dev/null || die "age is not installed"
  KEYS_FILE=$CHECK_FILE
  load_keys
  ok "$KEYS_FILE: cluster '$CLUSTER', ${#KEYS[@]} valid key shares ($SHARE_BYTES bytes each), no duplicates"
  KEYS=()
  audit "action=check-keys result=ok"
  exit 0
fi

# ---------------------------------------------------------------------------
# Prerequisites and binding checks
# ---------------------------------------------------------------------------
for cmd in kubectl curl jq; do command -v "$cmd" >/dev/null || die "$cmd is not installed"; done
[[ $MODE == status ]] || command -v age >/dev/null || die "age is not installed"
if $AUDIT; then
  command -v logger >/dev/null || die "logger is not installed (needed for --audit)"
  audit_write "action=start mode=$MODE" || { AUDIT=false; die "Cannot write to syslog – refusing to run with --audit"; }
fi

check_file "$CACERT" public
[[ $(sha256_of "$CACERT") == "$CACERT_SHA256" ]] || die "$CACERT does not match cacert_sha256 of profile '$PROFILE'"

ctx_cluster=$(kubectl config view -o jsonpath="{.contexts[?(@.name==\"$CONTEXT\")].context.cluster}" 2>/dev/null || true)
[[ -n "$ctx_cluster" ]] || die "kubectl context '$CONTEXT' not found"
ctx_server=$(kubectl config view -o jsonpath="{.clusters[?(@.name==\"$ctx_cluster\")].cluster.server}" 2>/dev/null || true)
[[ "$ctx_server" == "$API_SERVER" ]] || die "Context '$CONTEXT' points at '$ctx_server', profile '$PROFILE' expects '$API_SERVER'"

KUBECTL=(kubectl --context "$CONTEXT" -n "$NAMESPACE")
"${KUBECTL[@]}" get pods -l "$SELECTOR" -o name >/dev/null 2>&1 ||
  die "Cannot list pods in context '$CONTEXT', namespace '$NAMESPACE'"
info "${B}Profile:${N} $PROFILE  ${B}Cluster:${N} $CLUSTER  ${B}Context:${N} $CONTEXT ($API_SERVER)  ${B}Namespace:${N} $NAMESPACE"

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
PF_PID='' PF_LOG='' HOST='' PORT='' s=''

stop_forward() {
  if [[ -n "$PF_PID" ]]; then kill "$PF_PID" 2>/dev/null || true; wait "$PF_PID" 2>/dev/null || true; fi
  [[ -n "$PF_LOG" ]] && rm -f "$PF_LOG"
  PF_PID='' PF_LOG=''
}
cleanup() { stop_forward; KEYS=(); PLAIN=''; }
trap cleanup EXIT
trap 'cleanup; audit "result=aborted reason=signal"; exit 130' INT TERM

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
    audit "pod=$pod result=failed reason=port-forward"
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

# Seal status must be a complete, consistent object (SEC-14).
valid_status() {
  printf '%s' "$1" | jq -e '
    type == "object"
    and (.initialized | type) == "boolean"
    and (.sealed      | type) == "boolean"
    and (.migration   | type) == "boolean"
    and (.type        | type) == "string"
    and (.t | type) == "number" and (.n | type) == "number" and (.progress | type) == "number"
    and .t == (.t | floor) and .n == (.n | floor) and .progress == (.progress | floor)
    and .t >= 1 and .n >= .t and .progress >= 0 and .progress < .t
  ' >/dev/null 2>&1
}

# Response of sys/unseal must at least say sealed/progress/t consistently.
valid_unseal_response() {
  printf '%s' "$1" | jq -e '
    type == "object"
    and (.sealed | type) == "boolean"
    and (.t | type) == "number" and (.progress | type) == "number"
    and .progress >= 0 and .progress < .t
  ' >/dev/null 2>&1
}

# Fetches and validates the seal status of the forwarded pod into $s.
# Returns 0 if usable, 1 otherwise (with a message).
read_status() {
  local pod=$1
  s=''
  if ! s=$(bao seal-status 2>&1); then
    fail "$pod: no answer: ${s%%$'\n'*}"; audit "pod=$pod result=failed reason=no-answer"; return 1
  fi
  if ! valid_status "$s"; then
    fail "$pod: unexpected seal-status response – refusing"; audit "pod=$pod result=failed reason=invalid-status"; return 1
  fi
  if [[ $(field "$s" .initialized) != true ]]; then
    fail "$pod: OpenBao is not initialized"; audit "pod=$pod result=failed reason=not-initialized"; return 1
  fi
  if [[ $(field "$s" .type) != shamir ]]; then
    fail "$pod: seal type '$(field "$s" .type)' is not supported (shamir only)"; audit "pod=$pod result=failed reason=seal-type"; return 1
  fi
  if [[ $(field "$s" .migration) == true ]]; then
    fail "$pod: a seal migration is in progress – refusing"; audit "pod=$pod result=failed reason=migration"; return 1
  fi
}

# ---------------------------------------------------------------------------
# Status only
# ---------------------------------------------------------------------------
if [[ $MODE == status ]]; then
  rc=0
  printf '%s%-12s %-8s %-9s %s%s\n' "$B" POD SEALED PROGRESS VERSION "$N" >&2
  for pod in "${PODS[@]}"; do
    if start_forward "$pod" && read_status "$pod"; then
      [[ $(field "$s" .sealed) == true ]] && rc=1
      printf '%-12s %-8s %-9s %s\n' "$pod" "$(field "$s" .sealed)" \
        "$(field "$s" '"\(.progress)/\(.t)"')" "$(field "$s" '.version // "?"')" >&2
    else
      rc=1; printf '%-12s %serror%s\n' "$pod" "$R" "$N" >&2
    fi
    stop_forward
  done
  audit "action=end mode=status result=$([[ $rc -eq 0 ]] && echo all-unsealed || echo not-all-unsealed)"
  exit $rc
fi

# ---------------------------------------------------------------------------
# Unseal – order (SEC-15): status, files, keys, threshold, reset, unseal
# ---------------------------------------------------------------------------
unseal_pod() {
  local pod=$1 t progress resp i err
  read_status "$pod" || return 1                                     # 1. status
  if [[ $(field "$s" .sealed) == false ]]; then
    ok "$pod is already unsealed"; audit "pod=$pod result=already-unsealed"; return 0
  fi
  t=$(field "$s" .t); progress=$(field "$s" .progress)
  if [[ $progress -gt 0 ]] && ! $RESET; then
    fail "$pod: an unseal attempt is already in progress ($progress/$t keys) – someone else may be unsealing."
    fail "  Not touching it. Re-run with --reset to discard that attempt."
    audit "pod=$pod result=refused reason=attempt-in-progress progress=$progress/$t"
    return 1
  fi
  load_keys                                                          # 2.+3. files, keys
  if [[ ${#KEYS[@]} -lt $t ]]; then                                  # 4. threshold
    fail "$pod needs $t keys, the key file has ${#KEYS[@]}"
    audit "pod=$pod result=failed reason=too-few-keys"; return 1
  fi
  if [[ $progress -gt 0 ]]; then                                     # 5. reset (requested)
    warn "$pod: discarding the unseal attempt in progress ($progress/$t keys) as requested"
    if ! resp=$(printf '{"reset":true}' | bao_post unseal 2>/dev/null) || ! valid_unseal_response "$resp" \
       || [[ $(field "$resp" .progress) != 0 ]]; then
      fail "$pod: reset failed"; audit "pod=$pod result=failed reason=reset"; return 1
    fi
    audit "pod=$pod action=reset progress=$progress/$t"
  fi
  info "$pod is sealed (threshold $t) – unsealing …"                 # 6. unseal
  for ((i = 0; i < t; i++)); do
    if ! resp=$(printf '{"key":"%s"}' "${KEYS[$i]}" | bao_post unseal 2>/dev/null); then
      err=$(field "$resp" '.errors[0]? // empty' 2>/dev/null || true)
      fail "$pod: key $((i + 1)) rejected${err:+: $err}"
      audit "pod=$pod result=failed reason=key-rejected"
      return 1
    fi
    if ! valid_unseal_response "$resp"; then
      fail "$pod: unexpected response to key $((i + 1)) – stopping"
      audit "pod=$pod result=failed reason=invalid-unseal-response"
      return 1
    fi
    if [[ $(field "$resp" .sealed) == false ]]; then
      # Confirm with a fresh, validated status instead of trusting one response.
      if read_status "$pod" && [[ $(field "$s" .sealed) == false ]]; then
        ok "$pod unsealed"; audit "pod=$pod result=unsealed"; return 0
      fi
      fail "$pod: reported unsealed, but seal-status disagrees"
      audit "pod=$pod result=failed reason=unconfirmed"
      return 1
    fi
  done
  fail "$pod is still sealed after $t keys"
  audit "pod=$pod result=failed reason=still-sealed"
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
cleanup

if [[ $failed -gt 0 ]]; then
  fail "$failed of ${#PODS[@]} pods are not unsealed"
  audit "action=end result=incomplete failed=$failed"
  exit 1
fi
ok "All ${#PODS[@]} pods are unsealed"
audit "action=end result=ok"
