# btc-collider-rs

A high-performance Bitcoin address collision finder written in Rust.

---

## What is this?

This program searches for **Bitcoin private keys that derive wallet addresses matching a known set of addresses** on the blockchain.

It works by:

1. Loading a set of known Bitcoin addresses (e.g. the most funded wallets, or puzzle-transaction addresses)
2. Iterating over ranges of private key values
3. For each private key, computing the elliptic curve public key and its derived hash160 (the 20-byte value embedded in a wallet address)
4. Checking whether that hash160 matches any of the known addresses

If a match is found, the corresponding private key gives full spending control of the matched address.

> **Disclaimer:** This project is a cryptographic research and educational tool. Finding a real collision with a widely-used address is **astronomically unlikely** — the key space is ~2^256 and the address space is 2^160. The program is useful for verifying puzzle transactions (where keys are small and known to exist) and for exploring the security of Bitcoin's elliptic curve.

---

## How it works

### Elliptic-curve endomorphism

For each private key `k`, the program doesn't just check one public key. It exploits the **endomorphism** of the secp256k1 curve to derive up to **6 distinct public-key candidates per private key**, each of which is checked against the address set:

| Strategy | Description |
|---|---|
| `OriginalPoint` | `k · G` |
| `OriginalPointNegated` | `−(k · G)` |
| `OriginalPointLambda` | `-((k · G) · β)` where β is the curve constant |
| `OriginalPointLambdaNegated` | `−((k · G) · β)` |
| `OriginalPointLambdaSquared` | `-((k · G · β) · β)` |
| `OriginalPointLambdaSquaredNegated` | `−((k · G · β) · β)` |

Each candidate is hashed with **SHA-256 → RIPEMD-160** to produce the **hash160**, which is compared against the loaded addresses. Both compressed and uncompressed public key forms are checked, so up to **12 hash160 values** can match for a single private key.

### Search space

The key space is broken into `SearchSpace` ranges (start-inclusive, end-exclusive). A `SearchSpaceProvider` trait supplies the next range for each thread. Three providers are available (see **Modes** below).

### Multi-threading

The program runs as many threads as CPU cores (configurable). Each thread independently consumes ranges from a shared `SearchSpaceProvider`, hashes keys, and checks for collisions. Progress state is persisted to disk so a run can be resumed.

---

## Build & Run

```bash
# Install dependencies and build in release mode
cargo build --release

# Run the default mode (searches against addresses/latest.txt.gz)
cargo run --release
```

### CLI options

The native binary lives at `target/release/main` (from the `src/bin/main.rs` entry point) and can also be run via any `cargo run` invocation. It accepts the following arguments:

| Flag | Description | Default |
|---|---|---|
| `-r`, `--random` | Search randomly over the entire key space | off |
| `-p <NUM>`, `--puzzle <NUM>` | Search the key range for puzzle `#NUM` (i.e. `2^(NUM-1)` to `2^NUM`) | off |
| `--threads <N>` | Number of concurrent search threads | `num_cpus::get()` |
| `-t <MIN>`, `--timeout <MIN>` | Stop after N minutes | runs indefinitely |

### Run modes

| Mode | Flag | Search space |
|---|---|---|
| **Default** | *(none)* | Resumes from `searchspace/done.txt`; covers the full key space in fixed 1 000 000-key intervals, persisting progress to disk |
| **Random** | `--random` | Picks a random 800 000-key window from the full 256-bit space on each iteration |
| **Puzzle** | `--puzzle <N>` | Picks a random 800 000-key window from the range `2^(N-1) .. 2^N` |

### Changing the address list

By default the collider searches against the file pointed to by the `addresses/latest.txt.gz` symlink. To search a different address set, replace the symlink:

```bash
ln -sf /path/to/your_addresses.txt.gz addresses/latest.txt.gz
```

The file must be a **gzip-compressed text file**, one address per line.
Supported address types:

| Prefix | Type | Notes |
|---|---|---|
| `1…` | P2PK | hash160 of the public key (Base58Check) |
| `3…` | P2SH | *not yet supported — skipped* |
| `bc1…` | P2WPKH / P2WSH | segwit-v0 (hash160 for P2WPKH) |

---

## Usage examples

```bash
# Default — resume full key-space search across all cores
cargo run --release

# Random search for 30 minutes on 8 threads
cargo run --release -- -r -t 30 --threads 8

# Search for puzzle #10 (range 2^9 .. 2^10)
cargo run --release -- -p 10

# Resume a full search, stop after 2 hours
cargo run --release -- -t 120
```

---

## Output

### Terminal output

The program logs to the console at `INFO` level and writes a timestamped log file to `log/`:

```
log/2026-09-06T143000.log
```

Regular progress messages look like:

```
[ INFO] 0 collisions for 0000…0001-0000…2710 at 245 340 keys/sec
```

A collision prints:

```
[ INFO] Collision found for OriginalPoint, compressed.
        Key 000000000000000000000000000000000000000000000000000000000000007b
        in 0000…0001-0000…2710.
        WIF 5JkV…  (compressed form of the private key)
```

### Finding collisions in logs

A small helper script `collisions.sh` greps all log files for found collisions:

```bash
./collisions.sh
```

which runs:

```sh
grep -ri "Collision found" log/ | sort
```

---

## Testing

```bash
# Run all unit + integration + parameterized tests
cargo test

# Run the benchmark
cargo bench
```
