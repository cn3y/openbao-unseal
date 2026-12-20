# openbao-unseal

Unseals OpenBao pods in Kubernetes from your workstation. Each pod is reached through its own
`kubectl port-forward`; the unseal keys are kept in an [age](https://age-encryption.org/)-encrypted file.

- **Bound to one cluster.** A profile ties together kubectl context, API server, namespace, CA file
  (with its SHA-256), age identity, key file and cluster name. Before any key is decrypted the
  script checks that the context points at the profile's API server and that the CA file has the
  profile's hash; after decryption the key file's `# cluster=` header must match the profile.
  TLS trusts only that CA, not the system trust store. curl addresses the pod by its in-cluster
  name (a SAN of the pod certificate) and is routed to the port-forward with `--connect-to`.
- **Every API response is validated.** `initialized`, `sealed`, `type`, `t`, `n`, `progress` and
  `migration` must be present and consistent; an empty or invalid answer is an error, never a
  success. Only `shamir` seals are handled, and nothing is done during a seal migration. A reported
  unseal is confirmed with a fresh status.
- **Keys stay off the command line and off the disk.** They reach curl on stdin (not in `ps`) and
  never pass through here-strings or here-docs, which bash before 5.1 backs with temp files.
- **curl is isolated.** `~/.curlrc` is ignored (`-q`) and proxies are bypassed.
- **Fail closed.** Profile, identity and key file must be regular files (no symlinks) owned by you
  with mode 600/400, in a directory nobody else can write to. Key files may contain only the header
  and key shares without duplicates; every share is really decoded and must be canonical base64 of
  the expected length (33 bytes). JSON (e.g. init output with the root token) is refused. This
  cannot prove offline that a share belongs to this OpenBao – only OpenBao can.
- **Safe order.** Validate status, check files, decrypt and validate keys, check the threshold,
  reset (only with `--reset`), unseal. An unseal attempt already in progress may be someone else's:
  it is left alone unless you ask for it, and never reset before the keys are known to be usable.
- **Auditable.** With `--audit` every outcome goes to syslog, without key material. If syslog cannot
  be written at start, the script refuses to run; later failures produce a warning.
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

### 2. Encrypt only the unseal keys, labelled with the cluster

`bao operator init -format=json` returns the unseal keys **and** the root token. The root token is not
needed for unsealing and belongs somewhere else (password manager, or revoke it). The first line names
the cluster the keys belong to; it must match `cluster=` in the profile.

```bash
mkdir -p ~/.openbao && chmod 700 ~/.openbao
{ echo '# cluster=homelab'; jq -r '.unseal_keys_b64[]' openbao-init.json; } \
  | age -r age1… -o ~/.openbao/unseal-keys.age
```

Check a key file at any time, offline and without cluster access. It is decrypted and validated
(header, base64, share length, duplicates); only the number of keys is printed:

```bash
openbao-unseal --check-keys ~/.openbao/unseal-keys.age
```

#### Migrating an existing key file (e.g. to add the header)

Run it as one block. `pipefail` makes a failed decryption abort the whole block instead of
producing a new file with missing keys; the original stays as a backup, and the new file only
replaces it after `--check-keys` has accepted it (needs the profile from step 3):

```bash
(
  set -eu -o pipefail                               # works in bash and zsh
  cd ~/.openbao
  cp -p unseal-keys.age unseal-keys.age.bak         # keep until unsealing with the new file worked
  { echo '# cluster=homelab'
    age -d -i ~/.age/openbao-identity.age unseal-keys.age.bak
  } | age -r age1… -o unseal-keys.age.new
  chmod 600 unseal-keys.age.new
  openbao-unseal --check-keys ~/.openbao/unseal-keys.age.new
  mv unseal-keys.age.new unseal-keys.age
)
```

If anything fails, the block stops: `unseal-keys.age` is untouched and a leftover
`unseal-keys.age.new` can be deleted. Compare the number of keys `--check-keys` reports with what
you expect (e.g. 5), and delete `unseal-keys.age.bak` only after a real unseal worked.

Then remove the plaintext init file (`shred -u` on Linux; on macOS with APFS/SSD a secure overwrite is not
guaranteed – better never write it to disk unencrypted in the first place).

### 3. Profile

One file per cluster in `~/.config/openbao-unseal/<name>.conf` (`default.conf` is used without
`--profile`). Plain `key=value`; it is parsed, never sourced, and `~` is expanded.

```ini
cluster=homelab
context=homelab
api_server=https://192.168.20.10:6443
namespace=openbao
cacert=~/.openbao/ca.pem
cacert_sha256=<output of: shasum -a 256 ~/.openbao/ca.pem>
identity=~/.age/openbao-identity.age
keys=~/.openbao/unseal-keys.age
```

```bash
mkdir -p ~/.config/openbao-unseal && chmod 700 ~/.config/openbao-unseal
$EDITOR ~/.config/openbao-unseal/default.conf
chmod 600 ~/.config/openbao-unseal/default.conf
```

`api_server` must equal the server of that context in your kubeconfig
(`kubectl config view --minify --context homelab -o jsonpath='{.clusters[0].cluster.server}'`).
Optional keys: `selector` (default `app.kubernetes.io/name=openbao,component=server`),
`internal_svc` (default `openbao-internal`, used for `<pod>.<svc>.<ns>.svc.cluster.local`),
`timeout` (seconds per request, default 10) and `share_bytes` (decoded length of one key share,
default 33: OpenBao splits a 32-byte key, each Shamir share adds one byte).

### 4. Install

```bash
install -m 755 openbao-unseal.sh ~/.local/bin/openbao-unseal
```

## Usage

```bash
openbao-unseal -s                 # status of all pods, decrypts nothing
openbao-unseal                    # unseal every sealed pod
openbao-unseal openbao-1          # only this pod
openbao-unseal --audit            # also log to syslog (no key material)
openbao-unseal --reset openbao-2  # discard an attempt in progress, then unseal
openbao-unseal -p lab -s          # another cluster: ~/.config/openbao-unseal/lab.conf
```

| Option | |
|---|---|
| `-p`, `--profile NAME` | Profile to use (default `default`, or `OPENBAO_UNSEAL_PROFILE`) |
| `-s`, `--status` | Only show the seal status, decrypt nothing |
| `--check-keys FILE` | Validate a key file offline and print the number of keys; no cluster access |
| `--reset` | Discard an unseal attempt already in progress |
| `--audit` | Audit records to syslog via `logger` (user, host, profile, context, pod, result) |

Exit codes: `0` all pods unsealed, `1` at least one pod still sealed, unreachable or answering
unexpectedly, `2` usage, setup or safety error.

### Example

```
Profile: default  Cluster: homelab  Context: homelab (https://192.168.20.10:6443)  Namespace: openbao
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
