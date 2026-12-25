# The apkg ioctl protocol

The `apkg` daemon answers queries about its database through ioctls on its
mount: which package provides a file, which files are provided under a
prefix, which packages exist. One ioctl is one round trip to the daemon,
with no network and no package download: the answers come from the local
index.

Scripts can use [`apkg-ctl`](#apkg-ctl), which speaks this protocol.
Rust programs can use `apkg::provides::{query, list, packages}`. This
document is for everything else.

## Where to send it

Open the mount (`/pkg/main`, or `~/pkg/main` for a daemon run as a normal
user) read-only, and send the ioctl on that file descriptor. Any file or
directory of the mount works the same way.

Each query is about one database: the mount's (`main`) for one platform.
The request names the platform (`linux.arm64`); without one, it is the
daemon's host platform. A platform whose database the daemon hasn't loaded
yet is loaded first, downloaded if needed, as a lookup of
`/pkg/main/<name>.linux.arm64` would: the first query on it can take a
moment, and fails with `ENXIO` when the repository has no such database.

Besides its host platform, the repository has architecture-independent
packages in `<os>.any` and `any.any` (`linux.any`, `any.any`). A client
looking for something on this machine should ask the host platform first,
then those two, as `apkg-ctl` does by default.

```c
int fd = open("/pkg/main", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
```

The mount root opens, but it still cannot be listed: `getdents` on it fails
with `EPERM`.

When the root daemon runs with an overlay (`/pkg/.main-rw` exists),
`/pkg/main` is an overlayfs, which answers unknown ioctls with `ENOTTY`
itself. Send the ioctl to `/pkg/.main-ro` instead, the package tree under
the overlay: in general, on `ENOTTY` from `<base>/<db>`, retry on
`<base>/.<db>-ro`.

## Request numbers

FUSE only passes "restricted" ioctls to a filesystem: the kernel copies
exactly the number of bytes the request number encodes, in and out. Every
apkg request reads and writes one buffer, so the number is
`_IOWR('a', nr, char[size])`:

| nr | request | query | resume key |
|---:|---------|-------|------------|
| 1 | `APKG_IOC_PROVIDES`: providers of an exact path | path, e.g. `bin/python3` | (unused) |
| 2 | `APKG_IOC_LIST`: provided paths starting with a prefix | prefix, e.g. `man/man1/a` | last path received |
| 3 | `APKG_IOC_PACKAGES`: packages whose name starts with a prefix | prefix, e.g. `dev-lang.python` | last name received |
| 4 | `APKG_IOC_DATABASES`: the loaded databases | (unused, empty) | last platform received |
| 5 | `APKG_IOC_STATUS`: the daemon's version and state | (unused, empty) | (unused) |

`size` is chosen by the caller, from 64 to 16383 bytes (the size field has
14 bits). Bigger buffers mean fewer round trips for listings; 16376 is a
good choice. The type `'a'` and the number are what the daemon matches;
the size is whatever the caller encoded.

The encoding is the generic Linux one (x86, x86-64, arm, arm64, riscv):
direction in bits 30–31 (3 = read and write), size in bits 16–29, type in
bits 8–15, number in bits 0–7. For example
`_IOWR('a', 1, char[4096])` is `0xd0006101`.

## Request

All integers are in the host's byte order. The buffer holds:

| offset | size | field |
|-------:|-----:|-------|
| 0 | 4 | `u32 flags` |
| 4 | 4 | `u32` reserved, 0 |
| 8 | | query, NUL-terminated |
| | | resume key, NUL-terminated (empty: from the start) |
| | | platform, NUL-terminated, e.g. `linux.arm64` (empty: the host's) |
| | | zeros up to the buffer size |

The query and the key are at most 4096 bytes each. Missing strings after
the query count as empty: a request with only the query asks the host's
database, from the start. `APKG_IOC_DATABASES` ignores all three.

Flags:

| request | flag | meaning |
|---------|-----:|---------|
| `APKG_IOC_LIST` | 1 `APKG_LIST_COLLAPSE` | cut each path at the first `/` after the prefix, listing each such directory once: `man/` gives `man/man1/`, `man/man3/`, ... |
| `APKG_IOC_PACKAGES` | 1 `APKG_PACKAGES_ALL` | every version, not only the current one of each package |

Prefixes are plain string prefixes, not cut at `/` or `.`: `man/man1/a`
lists `man/man1/a2p.1`, `man/man1/awk.1`, ...; the empty prefix lists
everything.

## Reply

The reply overwrites the buffer:

| offset | size | field |
|-------:|-----:|-------|
| 0 | 4 | `u32 count`: entries that follow |
| 4 | 4 | `u32 flags`: 1 `APKG_REPLY_MORE` |
| 8 | | `count` entries |

Each entry starts on an 8-byte boundary:

| offset | size | field |
|-------:|-----:|-------|
| 0 | 4 | `u32 len`: bytes from this entry to the next (a multiple of 8) |
| 4 | 4 | `u32 mode` |
| 8 | 8 | `u64 size` |
| 16 | 2 | `u16` length of string 1 |
| 18 | 2 | `u16` length of string 2 |
| 20 | 2 | `u16` length of string 3 |
| 22 | 2 | `u16 flags`: 1 `APKG_ENTRY_CURRENT` (`APKG_ENTRY_PRIMARY` for databases), 2 `APKG_ENTRY_UNSIGNED` |
| 24 | | string 1, NUL; string 2, NUL; string 3, NUL; padding |

Lengths exclude the NUL. Use `len` to reach the next entry: later
versions may add fields after the strings.

### Provided paths (`APKG_IOC_PROVIDES`, `APKG_IOC_LIST`)

| field | meaning |
|-------|---------|
| string 1 | the path, e.g. `bin/python3`; a collapsed directory ends with `/` |
| string 2 | full name of the package that has it, e.g. `dev-lang.python.core.3.12.8.linux.amd64`; empty for a collapsed directory |
| string 3 | target of a symlink (empty otherwise) |
| `mode` | `st_mode`: file type and permission bits (`S_IFDIR` for a collapsed directory) |
| `size` | size in bytes (the target's length for a symlink) |
| `APKG_ENTRY_CURRENT` | the package is the version its name resolves to (`/pkg/main/<name without version>`, pins and unsigned images included) |

The path is relative to the package directory:
`/pkg/main/<string 2>/<string 1>` is the file.

`APKG_IOC_PROVIDES` returns every package that has the path, best first.
Packages are grouped by name without version (`dev-lang.python.core`). In
each group the version that name resolves to is used when it has the
path; otherwise the newest version that does, without
`APKG_ENTRY_CURRENT`. Groups whose current version has the path come
first, then by name. When the buffer is too small for all of them, the
reply has as many as fit and `APKG_REPLY_MORE`.

`APKG_IOC_LIST` returns paths in byte order, one entry per path with its
best provider (the first `APKG_IOC_PROVIDES` would give).

Packages converted by the old Go tools list no symlinks among the paths
they provide: `bin/python3`, a symlink to `python3.12`, is only found in
packages converted since. A path such a package has as a symlink can be
answered with an older version that had it as a file, without
`APKG_ENTRY_CURRENT`.

### Packages (`APKG_IOC_PACKAGES`)

| field | meaning |
|-------|---------|
| string 1 | full name, e.g. `dev-lang.python.core.3.12.8.linux.amd64` |
| string 2 | name without version, os and arch: `dev-lang.python.core` |
| string 3 | empty |
| `mode` | 0 |
| `size` | size of the package file in bytes |
| `APKG_ENTRY_CURRENT` | the version string 2 resolves to (pins and unsigned images included) |
| `APKG_ENTRY_UNSIGNED` | an unsigned image (daemon run with `-load_unsigned`) |

Names come in version order (`1.9` before `1.10`).

### Databases (`APKG_IOC_DATABASES`)

The databases the daemon has loaded: the host platform's, and those of
other platforms opened since by a lookup with a `.os.arch` suffix
(`/pkg/main/sys-libs.zlib.libs.linux.arm64`). This is what the control
socket's status page lists.

| field | meaning |
|-------|---------|
| string 1 | platform, e.g. `linux.amd64` |
| string 2 | database name, e.g. `main` |
| string 3 | version stamp of the database (`YYYYMMDDhhmmss`); empty when none was downloaded yet |
| `mode` | 0 |
| `size` | number of packages (all versions) |
| `APKG_ENTRY_PRIMARY` | the host platform's database, the one `/pkg/main/<name>` serves |

Entries are sorted by platform.

### Status (`APKG_IOC_STATUS`)

The daemon's version and state, as (key, value) entries: string 1 is the
key, string 2 the value, string 3 empty, `mode` and `size` 0. In this
order:

| key | value |
|-----|-------|
| `version` | the daemon's version, e.g. `0.1.0` |
| `build` | its build date tag, `YYYYMMDDhhmmss` UTC (the self-updater compares it with `azusa.apkg.core`'s) |
| `platform` | the host platform, the primary database's: `linux.amd64` |
| `database` | the database name: `main` |
| `channel` | the release channel: `stable` |
| `prefix` | the repository URL |
| `repository` | `reachable`, `unreachable` (a download just failed: downloads fail at once for a while) or `offline` |
| `cache_mem_used` | bytes held by open packages' caches |
| `cache_mem_budget` | their budget, bytes (`-cache_mem`) |

Later versions may add keys: look entries up by key. A daemon older than
this request answers `ENOTTY`, which also tells a client it lacks it.

### Listings

A listing returns what fits in the buffer. While the reply has
`APKG_REPLY_MORE`, send the request again with the last path (or name)
received as the resume key. A listing that changes between two pages (a
database update) resumes at the same place in the new one.

## Errors

The ioctl returns 0 on success, or -1 with `errno`:

| errno | when |
|-------|------|
| `ENOENT` | `APKG_IOC_PROVIDES`: nothing provides the path (listings return 0 entries instead) |
| `ERANGE` | the buffer is too small for even one entry |
| `EINVAL` | malformed request: no NUL after the query, a query or key over 4096 bytes, or an unknown platform |
| `ENXIO` | the repository has no database for the platform |
| `EIO` | the platform's database could not be loaded (repository unreachable, damaged download) |
| `ENOTTY` | unknown request: another type, number or direction (or an overlay, see above) |

## Serving the protocol

A program that serves packages from the library other than through its
FUSE server (another FUSE stack, a container runtime, a 9p server) can
answer the same ioctls in its own namespace, so that `apkg-ctl` and other
clients work there unchanged:

```rust
// cmd: the request number as received; input: the caller's buffer
// (_IOC_SIZE(cmd) bytes); out_size: how much it reads back.
match apkg::provides::handle_ioctl(&db, cmd, &input, out_size) {
    Ok(reply) => { /* copy `reply` to the caller's buffer, return 0 */ }
    Err(errno) if errno == libc::ENOTTY => { /* not an apkg request */ }
    Err(errno) => { /* fail the ioctl with errno */ }
}
```

`apkg::provides` also has the request encoder (`request`), the reply
decoders (`parse_reply`, `parse_packages`, `parse_databases`,
`parse_status`) and the
constants of this document.

## C

```c
#include <stdint.h>
#include <sys/ioctl.h>

#define APKG_IOC_PROVIDES   1
#define APKG_IOC_LIST       2
#define APKG_IOC_PACKAGES   3
#define APKG_IOC_DATABASES  4
#define APKG_IOC_STATUS     5
#define APKG_IOC(nr, size)  _IOC(_IOC_READ | _IOC_WRITE, 'a', (nr), (size))

#define APKG_LIST_COLLAPSE  1u
#define APKG_PACKAGES_ALL   1u
#define APKG_REPLY_MORE     1u
#define APKG_ENTRY_CURRENT  1u
#define APKG_ENTRY_UNSIGNED 2u
#define APKG_ENTRY_PRIMARY  1u

struct apkg_request {
	uint32_t flags;
	uint32_t reserved;
	char strings[];		/* query \0 resume key \0 platform \0 */
};

struct apkg_reply {
	uint32_t count;
	uint32_t flags;
	/* struct apkg_entry entries[]; */
};

struct apkg_entry {
	uint32_t len;
	uint32_t mode;
	uint64_t size;
	uint16_t lens[3];
	uint16_t flags;
	char strings[];		/* three NUL-terminated strings */
};
```

```c
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Print the packages that provide `path`. */
int which(const char *path)
{
	static union { char buf[4096]; uint64_t align; } u;
	struct apkg_request *req = (void *)u.buf;
	int fd = open("/pkg/main", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	memset(u.buf, 0, sizeof(u.buf));
	if (strlen(path) + 2 > sizeof(u.buf) - sizeof(*req))
		return -1;
	strcpy(req->strings, path);
	if (ioctl(fd, APKG_IOC(APKG_IOC_PROVIDES, sizeof(u.buf)), u.buf) < 0) {
		int e = errno;
		close(fd);
		return e == ENOENT ? 0 : -1;
	}
	close(fd);
	struct apkg_reply *r = (void *)u.buf;
	char *p = u.buf + sizeof(*r);
	for (uint32_t i = 0; i < r->count; i++) {
		struct apkg_entry *e = (void *)p;
		const char *pkg = e->strings + e->lens[0] + 1;
		printf("%s %s %o %llu%s\n", e->strings, pkg, e->mode,
		       (unsigned long long)e->size,
		       e->flags & APKG_ENTRY_CURRENT ? "" : " (older)");
		p += e->len;
	}
	return r->count;
}
```

## Python

```python
import fcntl, os, struct

def apkg_ioctl(nr, query, flags=0, after="", platform="", mount="/pkg/main", size=16376):
    """Send one request; returns (entries, more)."""
    req = struct.pack("=II", flags, 0) + b"".join(
        s.encode() + b"\0" for s in (query, after, platform))
    buf = bytearray(req.ljust(size, b"\0"))
    fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.ioctl(fd, (3 << 30) | (size << 16) | (ord("a") << 8) | nr, buf, True)
    finally:
        os.close(fd)
    count, rflags = struct.unpack_from("=II", buf, 0)
    out, o = [], 8
    for _ in range(count):
        length, mode, fsize, l1, l2, l3, eflags = struct.unpack_from("=IIQHHHH", buf, o)
        s = o + 24
        strs = []
        for l in (l1, l2, l3):
            strs.append(buf[s:s + l].decode())
            s += l + 1
        out.append((*strs, mode, fsize, eflags))
        o += length
    return out, bool(rflags & 1)

def provided_under(prefix):
    """Every path under `prefix`, with its best provider."""
    after = ""
    while True:
        page, more = apkg_ioctl(2, prefix, after=after)
        yield from page
        if not more or not page:
            return
        after = page[-1][0]
```

## apkg-ctl

`apkg-ctl` ships with the daemon and prints the answers, tab-separated,
one line per result:

```console
$ apkg-ctl provides bin/bash
bin/bash	app-shells.bash.core.5.3.p9.linux.amd64	100755	4709000	current
$ apkg-ctl ls man/man1/zsh
man/man1/zsh.1	app-shells.zsh.doc.5.9.2.linux.amd64	100644	20486	current
man/man1/zshall.1	app-shells.zsh.doc.5.9.2.linux.amd64	100644	20460	current
...
$ apkg-ctl ls -d man/
man/man1/		40755	0	current
man/man3/		40755	0	current
...
$ apkg-ctl packages dev-lang.python.core
dev-lang.python.core.3.12.8.linux.amd64	dev-lang.python.core	6857	current	signed
$ apkg-ctl packages -a dev-lang.python.core
dev-lang.python.core.2.7.16.linux.amd64	dev-lang.python.core	20019	older	signed
...
```

| command | columns |
|---------|---------|
| `provides <path>`, `ls [-d] [<prefix>]` | path, package, octal mode, size, `current` or `older`, symlink target (when there is one) |
| `packages [-a] [<prefix>]` | full name, name without version, size, `current` or `older`, `signed` or `unsigned` |
| `databases` | platform, name, version, package count, `primary` or `other` |
| `status` | key, value: `version`, `build`, `platform`, `database`, `channel`, `prefix`, `repository`, `cache_mem_used`, `cache_mem_budget` |

Without `-platform`, each query covers this machine's platform, then
`<os>.any` and `any.any`: `provides` lists their providers in that order,
`ls` takes each path from the first that has it, and `packages` lists them
one after the other. Those two are skipped when they can't be loaded.
`-platform linux.arm64` asks that database only.

It exits with 0 when something was found, 1 when nothing was, and 2 on
errors. `-base <dir>` and `-db <name>` select another mount than
`/pkg/main` (or `~/pkg/main`, when only that one is mounted).

A completion function, for example:

```bash
# complete man page paths provided by any package
_apkg_man() { COMPREPLY=($(apkg-ctl ls "man/man1/${COMP_WORDS[COMP_CWORD]}" | cut -f1 | sed 's,^man/man1/,,; s,\.1$,,')); }
```
