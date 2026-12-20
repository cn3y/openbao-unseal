# openbao-unseal

Unseals OpenBao pods in Kubernetes from your workstation. Each pod is reached through its own
`kubectl port-forward`; the unseal keys are kept in an [age](https://age-encryption.org/)-encrypted file.

- **Bound to one cluster.** The kubectl context is mandatory, and TLS is verified against a pinned
  CA file only, not the system trust store. curl addresses the pod by its in-cluster name (a SAN of
  the pod certificate) and is routed to the port-forward with `--connect-to`.
- **Keys stay off the command line and off the disk.** They reach curl on stdin (not in `ps`) and
  never pass through here-strings or here-docs, which bash before 5.1 backs with temp files.
- **curl is isolated.** `~/.curlrc` is ignored (`-q`) and proxies are bypassed.
- **Fail closed.** Key files must be regular files (no symlinks) owned by you with mode 600/400, in a
  directory nobody else can write to. A key file that contains the root token is refused.
- **No assumptions about the threshold.** It is read from `sys/seal-status`. An unseal attempt that
  is already in progress is left alone unless you pass `--reset` – it may be someone else's.
- **One failing pod does not stop the others.** The script ends with a summary and a clear
  exit code.
- **Decrypts only when needed.** If every pod is already unsealed, the key file is not touched.

## Requirements

- `kubectl` with a context that may create `pods/portforward` in the OpenBao namespace
- The CA certificate that signed the OpenBao certificate, as a PEM file
- `curl` (7.76 or newer), `jq`, `age`

Works with the bash 3.2 that ships with macOS.

```bash
# macOS
brew install age jq
# Debian/Ubuntu
sudo apt install age jq curl
```

## Setup

### 1. An age identity that is protected itself

The identity is the one secret that opens everything. Do not leave it as a plain file next to the
encrypted keys; protect it with a passphrase or bind it to hardware:

```bash
mkdir -p ~/.age && chmod 700 ~/.age

# Option A: passphrase-protected identity
age-keygen | age -p -o ~/.age/openbao-identity.age
# age-keygen prints the public key ("age1…") on stderr – note it for step 2

# Option B (macOS): key in the Secure Enclave, with Touch ID
#   brew install age-plugin-se
#   age-plugin-se keygen --access-control=any-biometry -o ~/.age/openbao-identity.age
# Option C: YubiKey via age-plugin-yubikey
```

### 2. Encrypt only the unseal keys

`bao operator init -format=json` returns the unseal keys **and** the root token. The root token is not
needed for unsealing and belongs somewhere else (password manager, or revoke it).

```bash
mkdir -p ~/.openbao && chmod 700 ~/.openbao
jq -r '.unseal_keys_b64[]' openbao-init.json \
  | age -r age1… -o ~/.openbao/unseal-keys.age
```

Then remove the plaintext init file (`shred -u` on Linux; on macOS with APFS/SSD a secure overwrite is not
guaranteed – better never write it to disk unencrypted in the first place).

The script also accepts the init JSON as the encrypted file, but only without `root_token`; a file that
contains it is refused.

### 3. Install

```bash
install -m 755 openbao-unseal.sh ~/.local/bin/openbao-unseal
```

## Usage

Set the two required values once, e.g. in your shell profile:

```bash
export OPENBAO_UNSEAL_CONTEXT=homelab
export OPENBAO_UNSEAL_CACERT=~/.openbao/ca.pem
```

```bash
openbao-unseal -s                 # status of all pods, decrypts nothing
openbao-unseal                    # unseal every sealed pod
openbao-unseal openbao-1          # only this pod
openbao-unseal --audit            # also log to syslog (no key material)
openbao-unseal --reset openbao-2  # discard an attempt in progress, then unseal
```

| Option | Default | |
|---|---|---|
| `--context CTX` | required | kubectl context of the target cluster |
| `--cacert FILE` | required | CA of the OpenBao certificate (pinned) |
| `-s`, `--status` | | Only show the seal status |
| `--reset` | | Discard an unseal attempt already in progress |
| `--audit` | | Audit record to syslog via `logger` (user, host, context, pod, result) |
| `-i`, `--identity FILE` | `~/.age/openbao-identity.age` | age identity |
| `-k`, `--keys FILE` | `~/.openbao/unseal-keys.age` | encrypted unseal keys |
| `-n`, `--namespace NS` | `openbao` | |
| `-t`, `--timeout SECS` | `10` | per request |

Environment variables with the same meaning: `OPENBAO_UNSEAL_CONTEXT`, `OPENBAO_UNSEAL_IDENTITY`, `OPENBAO_UNSEAL_KEYS`,
`OPENBAO_UNSEAL_CACERT`, `OPENBAO_UNSEAL_TIMEOUT`, `OPENBAO_NAMESPACE`, plus `OPENBAO_SELECTOR`
(default `app.kubernetes.io/name=openbao,component=server`) and `OPENBAO_INTERNAL_SVC`
(default `openbao-internal`, used for the pod hostnames `<pod>.<svc>.<ns>.svc.cluster.local`).

Exit codes: `0` all pods unsealed, `1` at least one pod still sealed or unreachable, `2` usage,
setup or safety error.

### Example

```
Context: homelab  Namespace: openbao  CA: /Users/you/.openbao/ca.pem
Decrypting unseal keys (age may ask for the identity passphrase) …
✓ openbao-0 is already unsealed
openbao-1 is sealed (threshold 3) – unsealing …
✓ openbao-1 unsealed
openbao-2 is sealed (threshold 3) – unsealing …
✓ openbao-2 unsealed
✓ All 3 pods are unsealed
```

## Security notes

- **Shamir on one device.** Keeping the threshold of key shares in one file removes the point of
  splitting them across people. In a one-person homelab that is a reasonable trade-off; make it
  knowingly.
- **No unattended unsealing with this script.** Running it from cron, systemd or a CronJob requires
  the identity to be readable without a passphrase. Storing identity and keys as Secrets in the
  same cluster lets anyone who can read those Secrets unseal OpenBao. If you want unattended
  unsealing, use OpenBao's auto-unseal (transit against another OpenBao, a cloud KMS or PKCS#11)
  instead.
- **Port-forward.** While a forward is open, local processes can reach that pod's API on a random
  localhost port. Unsealed or not, that API still requires a token for anything but the
  unauthenticated `sys/` endpoints.
- **Backups.** Back up the encrypted key file and the identity separately, never together.

## License

MIT – see [LICENSE](LICENSE).
