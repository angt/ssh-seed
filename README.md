# ssh-seed

Generate deterministic SSH keys from a passphrase or a 32-byte seed.
The built-in agent and passphrase prompt use POSIX APIs.

## Supported keys

| CLI argument                | Key type                       | Public key prefix     |
| --------------------------- | ------------------------------ |---------------------- |
| `mldsa44-ed25519` (default) | ML-DSA-44 + Ed25519 hybrid     | `ssh-mldsa44-ed25519` |
| `mldsa87-p384`              | ML-DSA-87 + ECDSA P-384 hybrid | `ssh-mldsa87-p384`    |
| `p384`                      | ECDSA P-384                    | `ecdsa-sha2-nistp384` |
| `rsa4096`                   | 4096-bit RSA                   | `ssh-rsa`             |

## Install from a release

Download prebuilt binaries from the [latest release](https://github.com/angt/ssh-seed/releases/latest).

## Build from source

Building from source requires Zig `0.17.1`.

```sh
zig build test
zig build -Doptimize=ReleaseFast install --prefix ~/.local

```

## Usage

### Run the agent

Start a shell with a long and unique passphrase. Inside that shell,
print a public key without entering the passphrase again.

```sh
ssh-seed -a
ssh-seed p384 example.org
```

Add the public key to the remote account's `authorized_keys`. Use the
exact name from `known_hosts`, including `[host]:port` if present. You
can also run a single command.

```sh
ssh-seed -a ssh user@example.org
```

The agent keeps the seed in memory for the lifetime of the command or
shell. It creates a temporary socket and sets `SSH_AUTH_SOCK` for the
child. Other processes running as you can also use the socket. The child
reads from the controlling terminal, or from `/dev/null` for a headless
command.

### Pipe a binary seed

`ssh-seed` reads the first 32 bytes and leaves any remaining input unread.
It works with streams like `/dev/urandom` without waiting for EOF. The
following commands use an existing entry named `seed` in
[angt/secret](https://github.com/angt/secret).

```sh
secret dump seed | ssh-seed p384 example.org
secret dump seed | ssh-seed -a
```

Input takes precedence over the agent. Inputs of 1–31 bytes are
rejected. With a terminal or empty stdin, public key requests first try
the agent at `SSH_AUTH_SOCK`. If unavailable, `ssh-seed` prompts on
`/dev/tty`. Starting an agent and exporting a private key (`-s`) always
require a seed or passphrase. Anyone with socket access can request
individual public keys.

### Passphrase recovery

There is no seed file or passphrase verifier. A typo produces different
keys. Changing the passphrase changes every derived key. Use a randomly
generated passphrase because a known public key and hostname allow
offline guessing. The fixed salt allows the same guess to be tested
across users.

### Host and algorithm selection

OpenSSH sends a signed session binding with the server's host key. The
agent verifies it and looks up a single literal name for that key across
both files. Hashed entries and CA entries are skipped. Unknown, revoked,
ambiguous and forwarded bindings are refused. Keep SSH host key checking
enabled. The remote username is part of the signed request. All users on
a host share the same derived identity.

The agent offers `mldsa87-p384`, `mldsa44-ed25519`, then `p384`. OpenSSH
selects a supported key that the server has authorized. Register only
the algorithms you want to allow. RSA-4096 remains available through the
CLI. Use `IdentitiesOnly no` for automatic selection. An unbound
`ssh-add -L` shows no keys. The agent signs only SSH login requests.

### Store a fresh 32-byte binary seed (optional)

```sh
head -c 32 /dev/urandom | secret set seed
```

### Print public key

Names are optional. You can use several, like `my-old-server 2026
reset`. Use the same arguments in the same order when you load the
private key. Names are case-sensitive. Quoting the whole phrase makes it
one name and gives a different key. Algorithm names and words starting
with `-` are reserved.

```sh
secret show seed | ssh-seed my-old-server 2026 reset
secret show seed | ssh-seed p384 work-server

```

### Load private key into ssh-agent (10 min)

```sh
secret show seed | ssh-seed -s my-old-server 2026 reset | ssh-add -t 600 -
secret show seed | ssh-seed p384 -s -C angt work-server | ssh-add -t 600 -

```
