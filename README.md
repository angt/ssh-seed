# ssh-seed

Generates deterministic SSH keys from a 32-byte binary seed on the fly.
Designed to pair with [angt/secret](https://github.com/angt/secret).

## Requirements

- **Zig:** `0.17.1`

## Build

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
