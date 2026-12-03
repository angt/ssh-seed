# ssh-seed

Generates deterministic SSH keys from a 32-byte binary seed on the fly.
Designed to pair with [angt/secret](https://github.com/angt/secret).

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

### Store a fresh 32-byte binary seed

```sh
head -c 32 /dev/urandom | secret set my-ssh-seed

```

### Print public key

Names are optional. You can use several, like `my-old-server 2026 reset`.
Use the same arguments in the same order when you load the private key.
Names are case-sensitive. Quoting the whole phrase makes it one name and
gives a different key. Algorithm names and words starting with `-` are reserved.

```sh
secret show my-ssh-seed | ssh-seed my-old-server 2026 reset
secret show my-ssh-seed | ssh-seed p384 work-server

```

### Load private key into ssh-agent (10 min)

```sh
secret show my-ssh-seed | ssh-seed -s my-old-server 2026 reset | ssh-add -t 600 -
secret show my-ssh-seed | ssh-seed p384 -s -C angt work-server | ssh-add -t 600 -

```
