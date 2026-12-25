# apkg

[![CI](https://github.com/AzusaOS/apkgrs/actions/workflows/ci.yml/badge.svg)](https://github.com/AzusaOS/apkgrs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/apkg.svg)](https://crates.io/crates/apkg)
[![docs.rs](https://img.shields.io/docsrs/apkg)](https://docs.rs/apkg)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

AzusaOS package manager, in Rust.

It ships as three things:

* **A library** (crate `apkg`) that gives access to AzusaOS packages. It keeps a
  signature-verified local index of a package database, resolves package names
  (including "latest version" matching), and reads files out of packages. Packages
  are downloaded on demand, block by block.
* **The `apkg` daemon** (features `fuse` + `bin`). It mounts the database as
  `/pkg/main` through FUSE. This is the binary AzusaOS and its tooling use.
  `apkg-ctl` asks it which package provides a file, what is provided under a
  path, and which packages exist.
* **Repository tools** (feature `tools`): `apkg-convert` builds signed
  packages from squashfs images, and `apkg-index` publishes databases.

Everything is pure Rust with no C dependencies. The only dependencies are the
first-party [`rsurl`](https://crates.io/crates/rsurl) (HTTP/TLS),
[`purecrypto`](https://crates.io/crates/purecrypto) (sha256, ed25519),
[`fstool`](https://crates.io/crates/fstool) (squashfs, with
[`compcol`](https://crates.io/crates/compcol) for decompression) and, with the
`watch` (default), `fuse` or `tools` feature,
[`oscall`](https://crates.io/crates/oscall) (system calls without libc). The FUSE server talks to `/dev/fuse` directly, without
libfuse. Release binaries (x86_64, aarch64, i686 and armv7) are built for
the libc-free fullrust targets, so they run on any Linux kernel with nothing
else installed.

## Installing

```console
$ curl -fsSL https://azusaos.github.io/apkgrs/install.sh | sh
```

The [script](site/install.sh) downloads the latest release for the machine's
architecture and installs it as `/usr/local/sbin/apkg`, through `sudo` (or
`doas`) when not run as root. On systemd it installs and starts
`apkg.service`; on OpenRC, `/etc/init.d/apkg`. Running it again upgrades: a
running daemon is restarted in place (`SIGUSR2`), so `/pkg/main` stays
mounted. `APKG_VERSION=v0.1.0` picks a release, `APKG_BIN` the install path,
and `APKG_NO_SERVICE=1` skips the service.

## Using the daemon

```console
$ apkg                      # as root: mounts /pkg/main, data in /var/lib/apkg
$ apkg                      # as a user: mounts ~/pkg/main, data in ~/.cache/apkg
$ ~/pkg/main/dev-lang.python.core/bin/python3 --version
Python 3.12.8
```

Options:

| flag | default | meaning |
|------|---------|---------|
| `-db <name>` | `main` | database name |
| `-data <dir>` | `/var/lib/apkg` (root, or `/mnt/*/AZUSA/apkg` if present), `~/.cache/apkg` | index and package cache |
| `-base <dir>` | `/pkg`, `~/pkg` | mount base |
| `-prefix <url>` | `https://data.apkg.net/` | repository |
| `-threads <n>` | `8` | FUSE worker threads kept running; more are started while all are busy, up to max(64, `n`), and leave after 10 s idle |
| `-channel <name>` | `stable` | release channel for version pins (`latest` ignores pins) |
| `-no_ctrl` | | don't open the control socket |
| `-no_self_update` | | don't install newer daemon builds from `azusa.apkg.core` |
| `-load_unsigned` | | serve unsigned squashfs images from `<data>/unsigned` (dangerous: not verified) |
| `-cache_days <n>` | `30` | hourly, delete cached packages unused for `n` days (`0` keeps everything) |
| `-cache_mem <size>` | `256M` | memory for open packages' caches (decompressed blocks, listings, hash tables), process-wide: past it the least recently used packages give theirs back, then are closed (reopened from the local cache when next used) |
| `-cache_max <size>` | `0` (none) | evict least recently used cached packages when the cache takes more than `size` bytes (`K`, `M`, `G`, `T` suffixes) |
| `-min_free <pct>` | `10` | evict them when free space on the cache's filesystem drops below `pct` percent (`0`: never), capped by `-min_free_max` |
| `-min_free_max <size>` | `2G` | at most this much free space is asked for (`0`: no cap): by default the daemon keeps min(10%, 2 GiB) free |

Non-root mounts need `fusermount3` (or `fusermount`). As root, if
`<base>/.<db>-rw` exists, the package tree is mounted read-only on
`<base>/.<db>-ro`, and an overlayfs with that writable upper layer is mounted on
`<base>/<db>`.

`SIGHUP` triggers a database update. Updates also run every hour. `SIGINT`
and `SIGTERM` unmount and exit. `SIGUSR2` restarts the daemon in place: the
new process inherits the open FUSE connection and the inode numbering, so the
mount, open files and working directories under it survive. The self-updater
uses this after installing a newer build. It checks `azusa.apkg.core` hourly,
and only installs binaries built from this project with a newer build date. The control socket listens on TCP and UDP port
100 (10000 for users). `GET /apkgdb/main` returns the status (database and daemon versions), `?action=list`
lists packages, and `?sub=linux.arm64` selects another platform. A UDP
`DISCOVER` datagram is answered with `tcp/<port>`. The control socket limits
what any caller can make the daemon spend: at most 32 connections at once
(more get `503`), a request head of at most 16 KiB (8 KiB request line, 64
header lines; `400`/`431` otherwise) received within 10 s (`408`), and
responses sent within 30 s. `DISCOVER` is answered at most 50 times per
second (bursts of 100). `?sub=` loads a platform not loaded yet at most once
per 10 minutes (`503` in between).

### Without network

Once the database has been downloaded, the daemon starts and runs without
network: names resolve from the local index, and packages already in the
cache are served from it. Only blocks never downloaded fail, with `EIO`.
When the repository can't be reached, downloads fail at once for 30 seconds
instead of each waiting for its own timeout, then the next one tries again.
No cache cleanup runs while the repository is unreachable, so nothing is
deleted that couldn't be downloaded again.

### Filesystem layout

* `/pkg/main` itself cannot be listed (it can be opened, for the
  [queries](#queries)). Looking up a name resolves a package:
  * an exact full name (`sys-libs.zlib.libs.1.3.1.linux.amd64`) is the package
    directory;
  * any prefix ending at a `.` boundary (`sys-libs.zlib.libs`, `…libs.1.3`) is a
    symlink to the latest matching version. Versions compare numerically.
* A `.os.arch` suffix (`….linux.arm64`) reaches another platform's database.
  That database is downloaded on first use.
* `/pkg/main/ld.so.cache` is the merged loader cache of every library package.
  When the machine runs 32-bit binaries (`linux.386` on amd64 with
  `CONFIG_IA32_EMULATION`, `linux.arm` on arm64 with `CONFIG_COMPAT` and a
  CPU that still has 32-bit mode), that platform's libraries are in it too,
  for its own loader: the daemon tries running a minimal 32-bit program at
  startup to know, and logs it.

### Queries

Each package lists the files it provides (`provides` in its metadata):
commands in `bin/` and `sbin/`, libraries, `pkgconfig/` and `cmake/` files,
Python modules, man and info pages. The local index keeps all of them, and
the daemon answers queries on them with ioctls on its mount, without network
or downloads. `apkg-ctl` makes them from scripts:

```console
$ apkg-ctl provides bin/bash          # which package has bin/bash
bin/bash	app-shells.bash.core.5.3.p9.linux.amd64	100755	4709000	current
$ apkg-ctl ls man/man1/zsh            # provided paths starting with man/man1/zsh
$ apkg-ctl ls -d man/                 # the directories under man/: man/man1/, ...
$ apkg-ctl packages dev-lang.python   # packages, current versions (-a: all)
$ apkg-ctl databases                  # loaded databases and their versions
linux.amd64	main	20261212093000	13746	primary
$ apkg-ctl status                     # the daemon's version, build and state
version	0.1.0
build	20261213010000
...
```

When several versions of a package have the file, the one its name resolves
to (`/pkg/main/dev-lang.python.core`, pins included) is used, or else the
newest that has it, marked `older`. Queries cover this machine's platform,
then the architecture-independent `linux.any` and `any.any`;
`-platform linux.arm64` asks another platform's database, which the daemon
loads (and downloads) if needed. The protocol, for programs in any
language, is described in [docs/ioctl.md](docs/ioctl.md); the library has
`Db::provided`, `Db::list_provided`, `Db::list_packages` and
`Db::databases`.

### Unsigned packages

With `-load_unsigned`, squashfs images in `<data>/unsigned`
(`/var/lib/apkg/unsigned` as root) are served as packages, without any
signature: for bootstrapping builds, like a Python package whose build needs
Python. An image named `<full name>.<os>.<arch>.squashfs`, e.g.
`dev-lang.python.core.3.13.0.linux.amd64.squashfs`, wins over the repository
for its name and every prefix of it (`dev-lang.python.core` then links to
it). The directory is watched (inotify), so images added, rebuilt or removed
are picked up as soon as they are written, before anything asks for them;
without the default `watch` feature, or where the directory can't be
watched, it is rescanned on access instead, at most once a second. If
there is no local database and the repository can't be reached, the daemon
still starts and serves the unsigned images. Their `/.ld.so.cache` is merged
into `ld.so.cache`, ahead of the signed packages', and the paths they
provide (what `apkg-convert` would list in their metadata) answer
`apkg-ctl provides` and `ls` like the repository's. The library takes the
directory as `Config::unsigned`.

### Release channels

The database can carry version pins per release channel: on `stable`, the
pin `dev-lang.python.core → 3.12` makes `dev-lang.python.core` resolve to the
latest `3.12.*` package instead of the latest overall. Exact and longer names
are unaffected. A channel without pins, or `latest`, always resolves to the
newest version. If a pinned version is missing, the latest is used and a
warning is logged.

## Repository tools

Both tools sign with ed25519 keys selected by the `HSM` environment variable,
as the Go tools did:

* `HSM=yubihsm2` uses a YubiHSM 2 through `yubihsm-connector`
  (`YUBIHSM_CONNECTOR`, default `localhost:12345`). It authenticates with auth
  key 1, taking the passphrase from `YUBIHSM_PASSWORD` or prompting for it. Keys
  are found by label: `pkg_sign_ed25519` for packages, `tpdb_sign_ed25519` for
  databases. The SCP03 session is implemented in Rust on purecrypto.
* `HSM=file:<path>` uses an ed25519 seed (64 hex characters) instead. It is for
  tests only and needs `-allow_untrusted`, since clients only trust the
  built-in keys.

```console
$ HSM=yubihsm2 apkg-convert sys-libs.zlib.libs.1.3.1.linux.amd64.squashfs
# → ~/projects/apkg-tools/repo/apkg/dist/main/sys-libs/zlib/libs/sys-libs.zlib.libs.1.3.1.linux.amd64-<hash>.apkg

$ HSM=yubihsm2 apkg-index -pin stable:dev-lang.python.core=3.12
```

`apkg-convert` writes `<category>/<name>/<subcat>/<full name>-<hash7>.apkg`
under `-out`. The metadata includes:
* `provides`, built from per-subcategory globs;
* `.virtual` links;
* for `libs` packages, the embedded `.ld.so.cache`.

Its output is byte-identical to the Go converter's, except that symlinks
are listed in `provides` (`bin/python3 → python3.12`): the Go converter left
them out. A reconverted published package without such symlinks gets the
same header hash.

`apkg-index` starts from the currently published database of each platform it
touches. It adds every `.apkg` under `-dir`; an empty `.apkg` file removes
that package instead. It applies `-pin`/`-unpin` changes, signs the result,
and uploads `<version>.bin`, `LATEST.txt` and `LATEST.jwt` with `aws s3`
(`-s3`, `-aws_profile`). Use `-no_upload -out <dir>` to keep the files
locally instead.

## Using the library

```toml
[dependencies]
apkg = "0.1"
```

```rust,no_run
use apkg::{Config, Db};

let db = Db::open(Config::new("main", "/tmp/apkg-cache"))?;
let zlib = db.find("sys-libs.zlib.libs")?;          // latest version
for e in zlib.read_dir("/lib64")? {
    println!("{} {:?}", e.name, e.kind);
}
let conf = zlib.read_file("/.ld.so.conf")?;
db.update()?;                                        // pull a newer database
# Ok::<(), apkg::Error>(())
```

Files are read in ranges (`read_at`); only the blocks touched are downloaded
and verified, into sparse `.apkg` files under `<path>/<db>/`. The library
never trims that cache on its own (the daemon does, after 30 days unused);
`db.clean_cache(max_age)` deletes the package files not used for `max_age`
(packages open in the process are kept unless idle that long, and are
transparently re-fetched if used again). `db.unload_idle(max_idle)` frees
the memory of idle packages, and `db.fill_step(max_bytes)` downloads the
rest of recently used ones, a step at a time.

To integrate it in an application:

* `Config::with_fetcher` routes every download through your own HTTP
  stack (a `Fetcher`); answers are verified against the signatures anyway.
* `Config::offline` / `Db::set_offline` stop all network access, and
  `Db::last_checked()` gives the age of the local index.
* Network failures are `Error::Unreachable { url, source }` (no answer:
  DNS, connect, TLS, timeout, offline) or `Error::Status { url, status }`.
* `apkg::set_logger` sends log lines to a callback instead of stderr.

Several processes may share one data directory: package files only ever
receive verified blocks, and index updates are atomic renames, read
through the file each `Db` loaded.

See `examples/browse.rs`:

```console
$ cargo run --example browse -- /tmp/apkg-cache sys-libs.zlib.libs /lib64
```

## Security model

The repository is untrusted. Everything is verified before it is used:

1. `LATEST.jwt` is an EdDSA token signed by a trusted database key. It names
   the current database version.
2. The database file (`APDB`) carries a sha256 of its data and an ed25519
   signature of its header by a trusted database key.
3. Each package header is identified by its sha256, which is listed in the
   signed database, and is signed by a trusted package key. The header holds
   the sha256 of the package's hash table.
4. The hash table has one sha256 per data block. Every block is checked
   before it is served, whether it was just downloaded or read back from the
   local cache. A damaged or partial cache heals itself.

Package data does not rely on the TLS channel: every block is verified, so
it would stay safe even over plain HTTP.

## Building

```console
$ cargo build --release --features bin,tools    # host build, for development
$ docker run --rm -v "$PWD":/src ghcr.io/karpeleslab/fullrust:latest \
      build --release --features bin,tools       # static libc-free build
$ docker run --rm -v "$PWD":/src -e CARGO_BUILD_TARGET=aarch64-unknown-linux-fullrust \
      ghcr.io/karpeleslab/fullrust:latest build --release --features bin,tools
```

Minimum Rust version: 1.95 (edition 2024).

## Testing

`cargo test --features bin,tools` runs the unit tests. The daemon itself is
tested in a VM, since mounting FUSE needs a kernel of its own (containers
usually can't):

```console
$ tests/vm/run.sh [path/to/apkg]
```

It boots the AzusaOS kernel in QEMU (KVM when `/dev/kvm` is usable) with an
initramfs built by `examples/vm_image.rs` from repository packages (kernel,
virtio-net modules, busybox) and the static apkg binary, built with the
fullrust image if no path is given. `tests/vm/tests.sh` then checks, against
the live repository:

* root mount: lookups, symlinks, read-only, `ld.so.cache`, file contents
  (compared with hashes taken through the library), parallel cold reads,
  running python from the mount;
* graceful restart (`SIGUSR2`): same mount, open fds and cwd keep working;
* cache eviction (`-cache_days` + `SIGHUP`): idle packages deleted, recently
  used kept, evicted packages re-fetched, even through an fd opened before;
* an unprivileged daemon mounting through `fusermount3`;
* unmount on `SIGTERM`.

`QEMU`, `VMTEST_DIR` (default `target/vmtest`, the package cache is kept
there) and `VMTEST_TIMEOUT` can be set. CI runs it after the fullrust build.

## License

MIT
