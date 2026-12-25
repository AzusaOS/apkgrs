# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2](https://github.com/AzusaOS/apkgrs/compare/v0.1.1...v0.1.2) - 2026-12-25

### Other

- unsigned images provide paths, and their directory is watched

## [0.1.1](https://github.com/AzusaOS/apkgrs/compare/v0.1.0...v0.1.1) - 2026-12-14

### Other

- the root mount is not nosuid, and is remounted if it comes up so

### Fixed

- the root mount is no longer `nosuid`, so setuid programs in packages work; a root mount that still comes up `nosuid` is remounted without it

## [0.1.0](https://github.com/AzusaOS/apkgrs/compare/v0.0.13...v0.1.0) - 2026-12-13

No changes since 0.0.13: the first 0.x minor release. From here on, a
release that keeps the public API compatible bumps the patch version
(0.1.x), and a breaking one the minor version (0.2.0).

## [0.0.13](https://github.com/AzusaOS/apkgrs/compare/v0.0.12...v0.0.13) - 2026-12-12

### Other

- ioctl queries for a platform not loaded go to the network share
- spell out a test helper's type for Rust 1.95 (MSRV)
- network-bound requests get their own share of workers
- vm test: fairness thresholds for the network share of workers
- a worker waiting to read takes runnable queued requests, and is woken for them
- a worker takes its next queued request under the lock it finishes with
- requests that wait for the network get their own share of workers
- remote, package: local-only mode, refusing to wait for the network
- refuse index sections past the end of the file before allocating
- name the generated database's package type (clippy)
- a damaged package cache is never served, and heals
- randomized damage to the local index
- randomized tests of the control socket
- randomized tests of ioctls, paging and name lookups
- randomized tests of requests, replies and the provides section
- Status reports the package memory budget; Config::cache_budget
- lookups and inode resolution scale with threads
- a lookup's slot hint is used only for the same package hash
- lookups and inode resolution without a shared lock
- merge into a new store, leaving the current one to its readers
- Published (per-thread lock copies) and AppendVec (lock-free reads)
- scaling of misses and inode resolution, 1 to 16 threads
- Export the package memory budget; -cache_mem for the daemon
- plainer module doc, no link to a private constant
- --many mode, memory held while touching many packages
- close any but the 16 most recently used packages when needed
- charge caches, listings and hash tables to the memory budget
- process-wide memory budget for open packages
- vm test: run.sh says what is tested
- vm test: cache bound (-cache_max, -min_free) and per-uid FUSE worker share
- vm test: apkg-ctl status (version, build as apkg -version, platform, repository)
- probe programs checked in CI
- test the probe programs' ELF headers, and that the i386 probe returns
- expose probe_program; probe example writes the probes and prints can_run
- no doc link to a private constant (docs build with -D warnings)
- readme, changelog, -threads help: the elastic FUSE worker pool
- a queued request that fails to parse still counts as answered
- the last idle worker never leaves
- elastic worker pool, one reader at a time, per-uid share
- Keep min(10%, 2 GiB) free on the cache's filesystem by default
- APKG_IOC_STATUS and apkg-ctl status: the daemon's version and state
- Wire the cache bound: -cache_max, -min_free, Db::trim_cache
- lookup speed, missing platforms, memory
- test pinned lookups, has_pins and walking from a key
- test unsigned images listed and looked up among signed packages, and released
- list_packages walks a few versions before searching past them, and sorts only to merge unsigned images
- scan unsigned images at open, so no lookup ever runs before the first scan
- no channel lock for partial names when there are no pins; bench_lookup measures scaling
- exact names through a hash map
- tests for missing platforms, released packages and list_packages
- cheaper lookups and queries, bounded memory, no repeated loads of missing platforms
- compare and build keys without allocating
- bench_lookup, timing name lookups and index queries
- package read and download changes
- path walk as a while-let loop (clippy)
- evict least recently used packages over a size bound
- bound the package downloads in flight
- read-locked caches, one-lock path walks, fragment located once
- readme, changelog: control socket limits
- answer busy connections reliably; tests for the control socket limits
- bound connections, request size and time; rate-limit DISCOVER; cache lists; throttle ?sub= loads

### Added

- Memory held by open packages (decompressed blocks, listings, hash
  tables) is bounded process-wide: 256 MiB by default, `-cache_mem <size>`
  for the daemon, `apkg::set_cache_budget` or `Config::cache_budget` in
  the library. Past it, the
  least recently used packages give back their caches first, then are
  closed (and reopened from the local cache when next used). Touching 400
  packages now holds about 240 MiB instead of over 700 MiB and growing.

- `apkg::fuse::probe_program` and the `probe` example write the 32-bit
  probe programs the daemon runs to decide whether a 32-bit platform's
  libraries go in `ld.so.cache`. CI now runs them for real: the i386 one
  natively, the ARM one under qemu and natively on an arm64 runner.

- `APKG_IOC_STATUS` and `apkg-ctl status`: the running daemon's version,
  build date, platform, database, channel, repository URL and whether the
  repository is reachable, and the memory held by open packages against
  its budget, as key/value pairs. The library has `apkg::BUILD_DATE` and
  `Db::status`.

- The package cache is bounded: the least recently used cached packages
  are evicted when free space on its filesystem drops below
  min(`-min_free` %, `-min_free_max`), by default min(10%, 2 GiB), or when
  the cache grows past `-cache_max <size>` (no size bound by default).
  Checked at startup, hourly (even while the repository is unreachable)
  and as downloads add data. Packages used in the last minute and unsigned
  images are never evicted. The library has `Config::cache_max`,
  `Config::cache_min_free`, `Config::cache_min_free_max` (all off by
  default), `Db::trim_cache` and `Db::downloaded_bytes`.

### Changed

- Requests that must wait for the network (package data or hash tables
  not yet cached, another platform's database) no longer hold back
  requests answered from the cache, those of the same user included:
  every request is first tried on local data only, and one that needs the
  network is handed to its own share of the FUSE workers (at most half of
  them, one uid at most 3/4 of that). With 80 reads of one user stuck on
  an unresponsive repository, that user's cached stats and reads went from
  stalling up to 130 s to answering within about 1 ms.
- Hardened against damaged or forged input: the ioctl server never writes
  a reply larger than the caller's buffer, even under 8 bytes (`ERANGE`),
  and a local index whose head was rewritten (with a matching checksum) can
  no longer make the daemon allocate a forged section length and abort: a
  section past the end of the file is refused first. Randomized tests
  cover the ioctl requests and replies, paging, name lookups, the control
  socket, and damaged local index and package files.
- Name lookups and inode resolution (every FUSE LOOKUP and GETATTR) no
  longer contend on shared locks: they scale with the FUSE worker threads
  (exact-name lookups about 14× faster at 16 threads, inode resolution
  about 20×). A database update no longer blocks lookups while it merges
  and writes the index: lookups use the previous index until the new one
  is ready.
- The FUSE server no longer stalls when requests wait for downloads:
  workers are added while all are busy (up to 64, or `-threads` if more)
  and leave after 10 s idle. One user may occupy at most 3/4 of them; their
  further requests wait for their own, so other users stay served. The
  kernel may have up to 512 readahead requests in flight (64 before), so
  one user's slow reads no longer hold back everyone's. Requests are
  answered 2–3× faster at low concurrency: one idle worker reads at a time
  instead of waking all of them for each request.
- Looking up `name.os.arch` for a platform the repository has no database
  for, or querying it by ioctl, no longer downloads anything each time: the
  failure is remembered for 10 minutes (30 seconds if the repository was
  unreachable or answered a server error), and the hourly update retries.
  Concurrent first lookups of a platform download it once.
- Memory no longer grows with every package ever looked up: idle packages
  are released by the idle unloader and rebuilt on use, with the same inode
  numbers.
- Lookups are faster (exact names through a hash map, no allocation for
  partial names and pins, no lock for the primary database), and a page of
  an `apkg-ctl` listing costs a bounded amount of work (up to 70× less for
  prefixed package listings).

- Parallel lookups and reads inside a package no longer serialize on
  locks: warm `stat` and small reads scale with threads (about 6–10× at 8
  threads), and a file's fragment block is located once.
- At most 16 package downloads are in flight at once, however many readers
  miss the cache: network and memory use stay bounded.
- Control socket hardened against abusive callers: capped concurrent
  connections, bounded request size and an overall time limit per request,
  rate-limited UDP `DISCOVER` replies, cached `?action=list` bodies, and
  `?sub=` no longer retries a missing platform's database on every request
  (once per 10 minutes).

## [0.0.12](https://github.com/AzusaOS/apkgrs/compare/v0.0.11...v0.0.12) - 2026-12-12

### Other

- include the 32-bit platform's libraries when it runs
- the root opens but lists nothing; test apkg-ctl
- Queries per platform database; a databases ioctl
- make the ioctl handler public (handle_ioctl)
- Queries on provided files and packages through ioctls; apkg-ctl
- Fail fast while the repository is unreachable; no cache cleanup then

### Added

- Queries on provided files and packages, answered by the daemon through
  ioctls on its mount (protocol in `docs/ioctl.md`), without network:
  which packages provide a path (`bin/python3`), the provided paths under
  a prefix, recursively or one level at a time (like S3's delimiter), and
  the packages whose name starts with a prefix, current versions only or
  all, and the loaded databases with their versions. Queries name the
  platform whose database they ask (the host's by default), which the
  daemon loads, and downloads, if it hasn't yet. Each answer has the mode and size of the file, and whether it comes
  from the version the package name resolves to.
- `apkg-ctl`, shipped with the daemon, runs those queries for scripts
  (`apkg-ctl provides bin/bash`, `apkg-ctl ls -d man/`,
  `apkg-ctl packages -a dev-lang.python`, `apkg-ctl databases`). By
  default it asks this machine's platform, then `<os>.any` and `any.any`;
  `-platform` asks another one. The install script installs it.
- The library has `Db::provided`, `Db::list_provided`,
  `Db::list_packages` and `Db::databases`, and `apkg::provides` has the protocol, a client, and
  `handle_ioctl`, which answers a request from its bytes: a filesystem
  serving packages its own way can answer the same ioctls.
- The local index (format 4) keeps every provided path; older indexes are
  converted once.

  Packages converted by the Go tools list no symlinks in `provides`
  (`bin/python3`): those are found once the packages are reconverted.

### Changed

- The merged `ld.so.cache` includes the 32-bit platform's libraries
  (`linux.386` on amd64, `linux.arm` on arm64) when the machine runs its
  binaries, which the daemon checks at startup by running a minimal
  32-bit program. That database is loaded at startup and with each
  update; `Config::ldso_extra` lists such platforms in the library.
- `/pkg/main` can be opened (for the queries); it still cannot be listed.
- When the repository can't be reached, downloads fail at once for 30
  seconds instead of each waiting up to 30 seconds for its connection to
  time out; then the next download tries again. Cached data is served as
  before. The daemon logs when the repository goes down and comes back.
- The daemon skips its hourly cache cleanup while the repository is
  unreachable: packages unused for `-cache_days` are only deleted when they
  could be downloaded again.

## [0.0.11](https://github.com/AzusaOS/apkgrs/compare/v0.0.10...v0.0.11) - 2026-12-12

### Other

- point each library at its newest package
- drop the differences from the Go version
- Install script on GitHub Pages

### Added

- An install script, published on GitHub Pages:
  `curl -fsSL https://azusaos.github.io/apkgrs/install.sh | sh` installs
  the latest daemon and starts it as a systemd or OpenRC service.

### Fixed

- The merged `ld.so.cache` points each library at its newest package.
  Candidates were taken in byte order of their paths, so an older
  version that sorted later won (lz4 1.9.4 over 1.11.1, ffmpeg 7.1 over
  7.1.6). They are now compared in version order.

## [0.0.10](https://github.com/AzusaOS/apkgrs/compare/v0.0.9...v0.0.10) - 2026-12-10

### Other

- changelog, readme: index format 3
- Index format 3: open reads and checks only the head; lazy ld.so.cache

### Performance

- Opening a database reads and checks only the head of the local index
  (format 3): the package metadata and the ld.so.cache entries, most of
  the file, are read on demand and each checked against its own sha256,
  and the head's checksum is computed on another core while it is
  decoded. `ld.so.cache` is built on first use, not at open. `Db::open`
  on the main database went from ~28 ms to ~4 ms. Older indexes are
  still read, and converted once where the cache directory is writable.

## [0.0.9](https://github.com/AzusaOS/apkgrs/compare/v0.0.8...v0.0.9) - 2026-12-10

### Other

- Bump fstool to 0.5.8
- readlink of a non-symlink is EINVAL, not EIO
- answer OPENDIR again; VM test waits for the restarted mount
- fewer round trips per open and per read
- cache package contents and missing names in the kernel
- never invalidate ld.so.cache synchronously from a worker
- package read performance
- Read file data by inode reference through a shared block cache
- Read squashfs inodes and listings by reference
- Package reads in parallel, keep file read handles, index directories
- lock-free cached reads, downloads and hashing outside the lock
- the ld.so.cache and status entries are unreleased
- Unsigned libraries in ld.so.cache; daemon version in the status page

### Added

- Unsigned images' own `/.ld.so.cache` is merged into `ld.so.cache`, after
  the signed packages' (an unsigned library wins), and the cache is rebuilt
  when images come and go: a bootstrapped `libpython` is found by the
  loader. The Go daemon left unsigned libraries out.
- The control socket's status shows the daemon's version and build date
  (`Daemon: apkg 0.0.9 (20261210…)`), to see which machines run what.

### Performance

- Reads of cached blocks no longer wait while another reader (or background
  filling) downloads or verifies a block of the same package; concurrent
  readers of one missing block download it once. Reopening a cached package
  writes nothing.
- Package contents are read by inode reference, with shared caches of
  decompressed blocks and no per-package lock: a stat of a fresh entry
  went from ~250 µs to under 1 µs, small-file reads are ~20× faster, and
  reads of one package scale with threads.
- Fewer FUSE round trips: no OPEN/FLUSH/RELEASE per open, package
  contents and missing names cached by the kernel (repeated Python starts went from ~300 requests each to almost none),
  reads up to 1 MiB.

### Fixed

- readlink of a directory or a regular file inside a package answers
  EINVAL again (EIO since the new package reader).
- A worker no longer hangs forever (with every reader of `ld.so.cache`)
  when reading `ld.so.cache` notices changed unsigned images.

## [0.0.8](https://github.com/AzusaOS/apkgrs/compare/v0.0.7...v0.0.8) - 2026-12-10

### Other

- Unsigned packages (-load_unsigned); survive panics while serving

### Added

- Unsigned packages, as the Go daemon's `-load_unsigned`: squashfs images
  in `<data>/unsigned` named `<full name>.<os>.<arch>.squashfs` are served
  without verification and win over the repository for their name and its
  prefixes (`Config::unsigned` in the library, `Package::is_unsigned`,
  `Db::list_unsigned`). Unlike Go: the latest version wins when several
  match, prefixes end at a `.`, images rebuilt in place are picked up, they
  keep their inodes across a graceful restart, and the database opens
  without network when only unsigned images are needed.

### Fixed

- A panic while answering a FUSE request (a bug, a package that trips the
  squashfs reader) is caught: the request gets EIO and the worker goes on,
  instead of the caller waiting forever and the worker thread dying.
  Locks recover from poisoning, so one panic no longer fails every later
  request touching the same package.

## [0.0.7](https://github.com/AzusaOS/apkgrs/compare/v0.0.6...v0.0.7) - 2026-12-10

### Other

- i686/armv7 builds and the bin/apkg self-update fix are unreleased
- read bin/apkg from the core package, fall back to apkg
- Release and CI: i686 and armv7 fullrust builds too

### Changed

- Release binaries for i686 and armv7 too, built with fullrust like x86_64
  and aarch64 (`apkg-<tag>-linux-{i686,armv7}.tar.gz`,
  `apkg_linux_{386,arm}.bz2`); CI builds every release architecture.

### Fixed

- The self-updater finds the daemon at `bin/apkg` in the core package, as
  packaged now, and still at `apkg` (the Go layout, which Go daemons read).

## [0.0.6](https://github.com/AzusaOS/apkgrs/compare/v0.0.5...v0.0.6) - 2026-12-10

### Other

- clean the package cache by default (30 days unused)
- Background download of recent packages; no download loop on corrupt blocks
- Unload idle packages from memory, by default in the daemon

### Added

- Idle packages are unloaded from memory: `Db::unload_idle(max_idle)`
  drops the squashfs index, hash table and directory caches of packages
  unused that long, keeping their cache files (the next access reopens
  them from disk, same inode numbers). The daemon does it every minute for
  packages idle 10 minutes, with no option: its memory no longer grows
  with every package ever touched.
- Background download of recently used packages, as the Go daemon did
  through smartremote: `Db::fill_step(max_bytes)` fills in the missing
  blocks of the packages loaded in memory, most recently used first, and
  marks a package complete once every block is verified. The daemon runs
  it in 1 MB steps whenever its filesystem has been idle for 5 seconds
  (`fuse::Server::idle_time`), so used packages end up fully local and
  usable offline. Filling doesn't count as use.

### Changed

- The daemon cleans its package cache by default: package files not used
  for 30 days are deleted (hourly, and on `SIGHUP`), instead of keeping
  everything forever. A file's age counts from the last time any process
  opened the package. `-cache_days` still overrides it (`0` keeps
  everything).

### Fixed

- A block the repository serves corrupt no longer causes repeated
  downloads: it is remembered for 10 minutes, during which reads needing it
  fail at once and background filling skips it; the good blocks of the
  same download are kept (they used to be thrown away with it), and a
  corrupt block in the read-ahead no longer fails a read of good blocks.
  A package whose background download fails is held back for a minute,
  doubling up to an hour, while the others go on.
- Errors raised while reading a package (an integrity failure, a network
  error) are no longer turned into plain i/o errors when they come back
  through the squashfs layer, where fstool keeps their type.

## [0.0.5](https://github.com/AzusaOS/apkgrs/compare/v0.0.4...v0.0.5) - 2026-12-10

### Other

- Release and CI: fullrust for x86_64 and aarch64, no glibc builds

## [0.0.4](https://github.com/AzusaOS/apkgrs/compare/v0.0.3...v0.0.4) - 2026-12-09

### Other

- recover from dead mounts, exit on a lost connection, test-run updates
- custom fetcher, offline mode, index age, log handler, typed network errors
- fstool 0.5.6, no more getrandom pin
- rsurl 0.1.23 (compcol 0.8)
- keep getrandom at 0.4.3 for the fullrust target
- Make system calls through oscall instead of inline assembly
- fstool 0.5.4, purecrypto 0.10.9, rsurl 0.1.22

### Added

- `Fetcher` trait and `Config::with_fetcher`: download through your own
  HTTP stack (proxy, authentication, metering, tests). Answers are still
  verified against the signatures.
- Offline mode: `Config::offline`, `Db::set_offline`, `Db::is_offline`.
  Nothing is downloaded; cached blocks and the local index stay usable.
- `Db::last_checked` / `SubDb::last_checked`: when the index was last
  checked against the repository, by any process sharing the data
  directory (the index file's mtime is refreshed on every successful check).
- `set_logger`: send log lines to a callback instead of stderr.
- `Package::start_ino` and `Package::inode_count` are public, with the
  inode numbering documented.
- Network errors are structured: `Error::Unreachable { url, source }` when
  no answer came (DNS, connect, TLS, timeout, offline) and
  `Error::Status { url, status }` for an unexpected HTTP status, with
  `is_unreachable()`, `status_code()` and constructors for fetchers.
- Daemon: a dead mount left by a daemon that died (`ENOTCONN`), and the
  overlay on top of it, are detached at startup instead of failing the
  mount; a live apkg mount is refused instead of mounted over.
- Daemon: exits (status 1, after unmounting) when the kernel drops its
  FUSE connection, so a supervisor restarts it.
- Self-update runs the candidate's `-version` first and installs it only
  if it runs and reports its package's date.

### Fixed

- A long-lived `Db` read package metadata from the index file by path and
  offset, so another process replacing the index made it read the wrong
  bytes. The index is now read through the handle it was loaded from.
- Overlay mode: the overlay was mounted before the FUSE server answered,
  so the kernel's statfs of the lower layer failed and the daemon could not
  start with `<base>/.<db>-rw` present.

### Changed

- System calls go through the first-party `oscall` crate (a private
  dependency of the `fuse` and `tools` features) instead of hand-written
  inline assembly; only the signal mask with its signalfd, the eventfd and
  terminal echo remain as small shims over `oscall::raw`.

## [0.0.3](https://github.com/AzusaOS/apkgrs/compare/v0.0.2...v0.0.3) - 2026-12-09

### Other

- Date tag from git commit time; self-update from the resolved core package
- Drop an agent worktree committed by mistake; ignore .claude/worktrees
- a temporary file per save, so concurrent index updates can't tear
- Tighten the public API so later releases can grow it without breaking

### Fixed

- Builds from a git checkout bake the commit time in as the date tag (as
  Go's `vcs.time` does), instead of `unknown`, which never self-updates.
  `APKG_DATE_TAG` and `date_tag.txt` still take precedence.
- The self-updater resolves `azusa.apkg.core` once and reads the binary
  from that exact versioned directory, so a database update moving the link
  mid-check can't pair one version's tag with another's binary (the Go
  updater's TODO). Links that don't carry a 14-digit date are refused.

- Several processes (or `Db`s) sharing a cache directory could corrupt
  each other's index update: they all wrote the same temporary file. Each
  save now uses its own, so the rename always installs a complete index.

### Changed

- The public API is now only what is meant to be used: the crate-root
  types and `fuse::{Mount, MountOptions, Server, Handoff}`. The internal
  modules (`apdb`, `sig`, `store`, `remote`, `http`, `jwt`, `fuse::abi`, ...)
  are private; the repository tools reach theirs through a hidden module.
- `Error`, `Lookup`, `Os`, `Arch`, `Config`, `Attr`, `DirEntry`,
  `CacheCleanup` and `MountOptions` are `#[non_exhaustive]`, so later
  releases can add variants and fields.
- `Error` no longer converts from `fstool` and `rsurl` errors, so neither
  crate is a public dependency.
- `Server::adopt(db, &handoff)` takes over a handed-over mount, inode
  numbering included; it replaces `Mount::inherited` and
  `Server::new_inherited`, and `InodeState` is internal.
- `json::Value` is re-exported as `JsonValue`; `cache::CacheCleanup`,
  `db::SubDb` and the `DEFAULT_*`/`LATEST_CHANNEL` constants are at the
  crate root.

## [0.0.2](https://github.com/AzusaOS/apkgrs/compare/v0.0.1...v0.0.2) - 2026-11-05

### Other

- never lose a request across graceful restart
- VM integration tests: AzusaOS kernel in QEMU against the live repository
- cache eviction under Unreleased
- Add Db::clean_cache and -cache_days to evict unused cached packages

### Fixed

- Graceful restart could lose a FUSE request read just before the
  handover, hanging the caller forever; workers now read under the gate.
  The inode state is also saved after in-flight requests are drained.

### Added

- Cache eviction: `Db::clean_cache(max_age)` deletes cached package files
  unused for `max_age`; the daemon runs it hourly and on `SIGHUP` with
  `-cache_days <n>` (fractions allowed).
- VM integration tests (`tests/vm/run.sh`): an AzusaOS kernel in QEMU runs
  the static daemon against the live repository, in CI too.

## [0.0.1](https://github.com/AzusaOS/apkgrs/compare/v0.0.0...v0.0.1) - 2026-11-04

### Other

- Add apkg-convert and apkg-index repository tools
- skip the page-cache store notification for empty data
- Port upstream apkg changes: release channels, graceful restart, self-update
- crates.io, docs.rs and license badges
- adaptive read-ahead in bytes, doubling on sequential misses

### Added

- Release channels with server-distributed version pins (`-channel`,
  `Config::channel`, `Db::set_channel`), as in apkg (Go) since 2026-03.
- Graceful restart on `SIGUSR2`: the new process inherits the FUSE
  connection and the inode allocation, so the mount survives.
- Self-updater from `azusa.apkg.core`, restricted to compatible builds.
- Repository tools (`tools` feature): `apkg-convert` and `apkg-index`
  binaries, ed25519 signing through a YubiHSM 2 (pure-Rust SCP03 client) or
  a seed file, pin management in `apkg-index`.
- Rust port of apkg: signed database sync (JWT + APDB), package lookup with
  version collation, on-demand block-verified package fetching, squashfs access
  through fstool.
- Pure-Rust FUSE server (`fuse` feature) and the `apkg` daemon (`bin` feature).
