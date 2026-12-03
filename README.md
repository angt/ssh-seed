# ssh-seed

Generates deterministic SSH keys from a 32-byte binary seed on the fly.
Designed to pair with [angt/secret](https://github.com/angt/secret).

## Requirements

- **Zig:** `0.17.1`

## Build

```sh
zig build test
zig build -Doptimize=ReleaseSafe install --prefix ~/.local

```

## Usage

### Store a fresh 32-byte binary seed

```sh
head -c 32 /dev/urandom | secret set my-ssh-seed

```

### Print public key

```sh
secret show my-ssh-seed | ssh-seed
secret show my-ssh-seed | ssh-seed p384

```

### Load private key into ssh-agent (10 min)

```sh
secret show my-ssh-seed | ssh-seed private -C angt | ssh-add -t 600 -
secret show my-ssh-seed | ssh-seed p384 private | ssh-add -t 600 -

```
