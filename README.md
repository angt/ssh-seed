# ssh-seed

Generate deterministic SSH keys from a passphrase or a 32-byte seed.
The built-in agent runs on Linux (with `/proc`) and macOS. Login requires
a client that sends `session-bind@openssh.com` (OpenSSH 8.9+) and a host
key the agent can verify.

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
child. The child reads from the controlling terminal, or from `/dev/null`
for a headless command.

For each connection, the agent checks that the process runs as you and
is the shell or command it started, or one of its descendants. Copying
`SSH_AUTH_SOCK` into another terminal or an existing tmux server won't
grant access. The agent rejects connections if it can't verify ancestry.

Only run trusted programs in the agent shell. An allowed process can
share its connection, and process IDs can be reused.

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
`-e` and `-S` with the running agent and no seed on stdin.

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

In the agent shell, use `-e` for SSH login or `-S` for signing files,
commits and tags. Both print the public key.

```sh
ssh-seed p384 -e work/login
ssh-seed p384 -S work/sign > work.pub
ssh-keygen -Y sign -U -f work.pub -n file README.md
```

After verifying the SSH session binding, the agent offers `-e` keys
(newest first), then server-specific keys. These keys can only sign
login requests for that session. An invalid or unsupported host key
ends the agent connection.

Unbound clients such as `ssh-keygen` and `ssh-add -L` only see `-S`
keys. They can only request OpenSSH SSHSIG signatures. An older SSH
client may see these public keys, but cannot use them to log in.

Use distinct names for login and signing. The flag controls how the
agent uses the key. It does not change the key itself. To change roles,
remove the key first with `ssh-seed p384 -d work/sign`. Use `-D` to
remove all exposed keys. Anyone with socket access can remove and
register keys.

### Sign Git commits and tags

Leave `user.signingkey` unset. Git runs the command below each time it
needs the signing key. If you previously used `-e` here, switch to `-S`
and keep the same algorithm and name to preserve the public key.

```ini
[gpg]
    format = ssh
[gpg "ssh"]
    defaultKeyCommand = sh -c 'printf key:: && ssh-seed -S p384 github/sign'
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
