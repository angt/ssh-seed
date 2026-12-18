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
zig build -Doptimize=fast install -p ~/.local
```

## Usage

### Run the agent

Start an agent shell, then try connecting. Verify the server fingerprint
before accepting it. Even if login fails, OpenSSH can ask the agent for
keys. Run `-x` to print your public key for that server.

```sh
ssh-seed
ssh user@example.org
ssh-seed p384 -x
```

Add the public key to the remote account's `authorized_keys`, then
connect again. Use `ssh -S none` to force a fresh connection.

`-x` uses the last host key verified by the running agent. All terminals
and background jobs sharing the agent can change it. Connections that
skip the agent or use an unsupported host key leave it unchanged.

To run a single command with the agent, use `--`.

```sh
ssh-seed -- ssh user@example.org
```

The agent keeps the seed in memory for the lifetime of the command or
shell. It creates a temporary socket and sets `SSH_AUTH_SOCK` for the
child. Other processes running as you can also use the socket. The child
reads from the controlling terminal, or from `/dev/null` for a headless
command.

### Pipe a binary seed

`ssh-seed` reads the first 32 bytes and leaves any remaining input
unread. It works with streams like `/dev/urandom` without waiting for
EOF. This example uses an existing entry named `seed` in
[angt/secret](https://github.com/angt/secret).

```sh
secret dump seed | ssh-seed
```

`-x` ignores stdin. For named keys, input takes precedence over the
agent. Inputs of 1–31 bytes are rejected. With a terminal or empty
stdin, public key requests first try the agent at `SSH_AUTH_SOCK`. If
unavailable, `ssh-seed` prompts on `/dev/tty`. Starting an agent and
exporting a private key (`-s`) always require a seed or passphrase. Use
`-e` with the running agent and no seed on stdin.

### Passphrase recovery

There is no seed file or passphrase verifier. A typo produces different
keys. Changing the passphrase changes every derived key. Use a randomly
generated passphrase because a known public key and server fingerprint
allow offline guessing. The fixed salt allows the same guess to be
tested across users.

### Host and algorithm selection

The agent derives one identity per server key. Servers that share a key
share an identity. Before a server changes keys, add your new public key
to the server. Keep SSH host key checking enabled.

The agent offers `mldsa87-p384`, `mldsa44-ed25519`, then `p384`. OpenSSH
selects a supported key that the server has authorized. Register only
the algorithms you want to allow. RSA-4096 remains available through the
CLI. Use `IdentitiesOnly no` for automatic selection.

### Expose a key

Inside the agent shell, `-e` prints the public key and makes it available
for login and signing until the agent exits.

```sh
ssh-seed -e p384 work > work.pub
ssh-add -L
ssh-keygen -Y sign -U -f work.pub -n file README.md
```

The agent lists exposed keys first (newest first), then the server-specific
keys. Remove exposed keys with `-d` to fall back to the server-specific
keys. SSH may offer any exposed key to any server, including
keys used for Git. Anyone with socket access can expose keys and ask the
agent to sign arbitrary data.

### Sign Git commits and tags

Leave `user.signingkey` unset to let Git expose the key automatically. A
different seed signs with a different key.

```ini
[gpg]
    format = ssh
[gpg "ssh"]
    defaultKeyCommand = sh -c 'printf key:: && ssh-seed -e p384 github/sign'
[commit]
    gpgsign = true
```

### Store a fresh 32-byte binary seed (optional)

```sh
head -c 32 /dev/urandom | secret set seed
```

### Print public key

Use `ssh-seed mldsa44-ed25519` for the default key with no name.
You can use several names, like `my-old-server 2026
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
