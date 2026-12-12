#!/bin/sh
# apkg integration tests, run as root inside the test VM (see run.sh).
# Prints "APKG-VMTEST: PASS" or "APKG-VMTEST: FAIL <n>" at the end.
. /test/env
FAILS=0
DATA=/var/lib/apkg
LOG=/tmp/apkg.log
M=/pkg/main

ok() { echo "ok   - $*"; }
fail() { echo "FAIL - $*"; FAILS=$((FAILS + 1)); }
check() { # check <description> <command...>
    d=$1; shift
    if "$@" > /tmp/check.out 2>&1; then ok "$d"; else fail "$d"; sed 's/^/       /' /tmp/check.out | tail -20; fi
}
wait_for() { # wait_for <seconds> <command...>
    n=$1; shift
    while [ "$n" -gt 0 ]; do "$@" > /dev/null 2>&1 && return 0; sleep 1; n=$((n - 1)); done
    return 1
}
mounted() { grep -q " $1 fuse" /proc/mounts; }
log_has() { grep -q "$1" "$LOG"; }
apkg_pid() { pidof apkg | tr ' ' '\n' | while read -r p; do [ "$(stat -c %u /proc/$p)" = "$1" ] && echo "$p"; done | head -1; }
drop_caches() { sync; echo 3 > /proc/sys/vm/drop_caches; }
expected() { grep " $1\$" /test/expected.sha256 | cut -d' ' -f1; }
end() {
    if [ "$FAILS" -ne 0 ]; then
        for f in /tmp/apkg*.log; do echo "---- $f ----"; tail -40 "$f"; done
        echo "APKG-VMTEST: FAIL $FAILS"
    else
        echo "APKG-VMTEST: PASS"
    fi
    exit "$FAILS"
}

echo "kernel $(uname -r), apkg $(apkg -version)"

# ---- root daemon ----------------------------------------------------------
# a cache_days of 0.0001 (~8.6 s) makes eviction testable; it only runs on
# SIGHUP and hourly
apkg -no_self_update -no_ctrl -data $DATA -base /pkg -cache_days 0.0001 > $LOG 2>&1 &
check "root: mounted $M" wait_for 120 mounted $M
mounted $M || end
# it opens (for apkg-ctl's ioctls), but lists nothing: reading it fails
check "root: listing the root shows nothing" sh -c "[ -z \"\$(ls -A $M 2>/dev/null)\" ]"
check "root: ld.so.cache served" sh -c "[ -s $M/ld.so.cache ]"
check "root: partial name is a symlink" sh -c "[ \"\$(readlink $M/$PKG0_SHORT)\" = $PKG0 ]"
check "root: unknown name is ENOENT" sh -c "! ls $M/no.such.package.linux.amd64"
check "root: read-only" sh -c "! touch $M/$PKG0/x"
check "root: file contents (sequential)" sha256sum -c -s /test/expected.sha256
drop_caches
check "root: file contents (4 parallel readers, cold page cache)" sh -c '
    pids=; for i in 1 2 3 4; do (shuf /test/expected.sha256 | sha256sum -c -s) & pids="$pids $!"; done
    r=0; for p in $pids; do wait $p || r=1; done; exit $r'
check "root: run python from the mount" sh -c "[ \"\$($M/dev-lang.python.core/bin/python3 -c 'print(6*7)')\" = 42 ]"
check "root: package cache files exist" sh -c "[ -s $DATA/main/$PKG0_CACHE ] && [ -s $DATA/main/$PKG1_CACHE ]"

# ---- queries (apkg-ctl, ioctls on the mount) -------------------------------
TAB=$(printf '\t')
check "ctl: packages, current version" sh -c "apkg-ctl packages $PKG0_SHORT | grep -q '^$PKG0$TAB.*${TAB}current$TAB'"
check "ctl: provides" sh -c "apkg-ctl provides bin/busybox | grep -q '${TAB}sys-apps.busybox.core\.'"
check "ctl: nothing provides it, exit 1" sh -c "apkg-ctl provides bin/no-such-command; [ \$? = 1 ]"
check "ctl: ls one level" sh -c "apkg-ctl ls -d '' | cut -f1 | grep -qx bin/"
check "ctl: ls recursive" sh -c "apkg-ctl ls bin/busy | cut -f1 | grep -qx bin/busybox"
check "ctl: the any databases were loaded" sh -c "apkg-ctl databases | grep -q '^any.any${TAB}main$TAB'"
check "ctl: primary database listed" sh -c "apkg-ctl databases | grep -q '^linux.amd64${TAB}main$TAB.*${TAB}primary$'"
check "ctl: unknown platform refused" sh -c "apkg-ctl -platform linux.vax packages; [ \$? = 2 ]"
# `apkg -version` prints "apkg <version> (<date tag>)": the daemon reports
# the same build
VERSION=$(apkg -version | cut -d' ' -f2)
BUILD=$(apkg -version | sed -n 's/.*(\(.*\))$/\1/p')
status_is() { # status_is <apkg-ctl options...> -- <key> <value>
    a=; while [ "$1" != -- ]; do a="$a $1"; shift; done; shift
    # shellcheck disable=SC2086
    apkg-ctl $a status | grep -qx "$1$TAB$2"
}
apkg-ctl status | sed 's/^/       status: /'
check "ctl: status version $VERSION" status_is -- version "$VERSION"
check "ctl: status build $BUILD (as apkg -version)" status_is -- build "$BUILD"
check "ctl: status platform" status_is -- platform linux.amd64
check "ctl: status database, channel" sh -c "apkg-ctl status | grep -qx 'database${TAB}main' && apkg-ctl status | grep -qx 'channel${TAB}stable'"
check "ctl: status repository reachable" status_is -- repository reachable

# ---- graceful restart -----------------------------------------------------
echo "step: restart setup"
F0=$(grep " $M/$PKG0/" /test/expected.sha256 | tail -1 | cut -d' ' -f3)
echo "step: open $F0"
exec 3< "$F0"
cd "$M/$PKG1/bin"
PID=$(apkg_pid 0)
# concurrent traffic (opens, reads, closes => FLUSH/RELEASE) during restarts
rm -f /tmp/load.stop /tmp/load.err
LOADPIDS=
for i in 1 2 3; do
    ( while [ ! -e /tmp/load.stop ]; do
        drop_caches
        shuf /test/expected.sha256 | sha256sum -c -s || echo "reader $i failed" >> /tmp/load.err
      done ) &
    LOADPIDS="$LOADPIDS $!"
done
sleep 2
for r in 1 2 3; do
    echo "step: SIGUSR2 #$r to $PID"
    kill -USR2 "$PID"
    wait_for 60 sh -c "[ \$(grep -c 'took over FUSE connection' $LOG) -ge $r ]" || break
    sleep 2
done
check "restart: 3 restarts under load, new process took over" sh -c "[ \$(grep -c 'took over FUSE connection' $LOG) -eq 3 ]"
touch /tmp/load.stop
loads_done() { for p in $LOADPIDS; do [ -d /proc/$p ] && [ "$(cut -d' ' -f3 /proc/$p/stat)" != Z ] && return 1; done; return 0; }
check "restart: concurrent readers finished (no lost request)" wait_for 120 loads_done
check "restart: concurrent readers saw correct data" sh -c "[ ! -s /tmp/load.err ] || { cat /tmp/load.err; false; }"
check "restart: same pid, still mounted" sh -c "[ '$(apkg_pid 0)' = $PID ] && grep -q ' $M fuse' /proc/mounts"
drop_caches
check "restart: fd opened before still reads" sh -c "[ \"\$(sha256sum <&3 | cut -d' ' -f1)\" = $(expected "$F0") ]"
check "restart: cwd inside the mount still works" sh -c "ls . | grep -q busybox && [ -x ./busybox ]"
check "restart: new lookups work" sha256sum -c -s /test/expected.sha256
exec 3<&-
cd /

# ---- cache eviction ---------------------------------------------------------
exec 3< "$F0"            # keep a file of PKG0 open across its eviction
sleep 10
drop_caches
cat "$M/$PKG1/bin/busybox" > /dev/null   # PKG1 used recently: kept
kill -HUP "$(apkg_pid 0)"
check "evict: cleanup ran" wait_for 60 log_has "cache cleanup: removed"
check "evict: idle package files deleted" sh -c "[ ! -e $DATA/main/$PKG0_CACHE ] && [ ! -e $DATA/main/$PKG2_CACHE ]"
check "evict: recently used package kept" test -s "$DATA/main/$PKG1_CACHE"
drop_caches
check "evict: open fd of an evicted package still reads" sh -c "[ \"\$(sha256sum <&3 | cut -d' ' -f1)\" = $(expected "$F0") ]"
check "evict: evicted packages are fetched again" sha256sum -c -s /test/expected.sha256
check "evict: cache file recreated" test -s "$DATA/main/$PKG0_CACHE"
exec 3<&-

# ---- unprivileged daemon (fusermount3) -------------------------------------
cp "$M/$FUSE_PKG/bin/fusermount3" /usr/bin/fusermount3 && chmod 4755 /usr/bin/fusermount3
UM=/home/user/pkg/main
as_user() { su -s /bin/sh user -c "$*"; }
as_user exec apkg -no_self_update -no_ctrl > /tmp/apkg-user.log 2>&1 &
check "user: mounted $UM through fusermount3" wait_for 120 mounted $UM
check "user: cache in ~/.cache/apkg" sh -c "ls /home/user/.cache/apkg/ | grep -q apkgdb"
sed "s#$M/#$UM/#" /test/expected.sha256 > /tmp/user.sha256
check "user: file contents" as_user sha256sum -c -s /tmp/user.sha256
user_python() { [ "$(as_user "$UM/dev-lang.python.core/bin/python3 -c 'print(6*7)'")" = 42 ]; }
check "user: run python from the user mount" user_python
kill -TERM "$(apkg_pid 1000)"
check "user: unmounted on SIGTERM" wait_for 30 sh -c "! grep -q ' $UM fuse' /proc/mounts"

# ---- more daemons, each with its own data dir and mount -------------------
# (the root daemon on /pkg/main keeps running; these are stopped by pid
# before the sections below, which find the root daemon with apkg_pid)
now() { cut -d' ' -f1 /proc/uptime; }
# cache_kib <dir>: disk space of the package files below <dir>, KiB
cache_kib() { find "$1" -name '*.apkg' -exec du -k {} + | awk '{ s += $1 } END { print s + 0 }'; }
avail_kib() { df -Pk "$1" | awk 'NR == 2 { print $4 }'; }
nthreads() { ls "/proc/$1/task" | wc -l; }
# new_data <dir>: a data dir with the index of $DATA (no download needed)
new_data() { mkdir -p "$1/main" && cp $DATA/*.apkgdb "$1/"; }
# old_file <path> <KiB> <year>: a cached package file last used in <year>
# (trimming only looks at names, sizes and times of files no package has
# open)
old_file() {
    mkdir -p "$(dirname "$1")"
    dd if=/dev/zero of="$1" bs=1k count="$2" 2> /dev/null
    touch -d "$3-01-01 00:00:00" "$1"
}
# stop <pid> <mount>: SIGTERM, then wait for the unmount and the exit
stop() {
    kill -TERM "$1"
    wait_for 30 sh -c "! grep -q ' $2 fuse' /proc/mounts" || fail "stop: $2 still mounted"
    wait_for 30 gone "$1" || fail "stop: daemon $1 still running"
    wait "$1" 2> /dev/null
}
# gone <pid>: exited (a zombie counts)
gone() { [ ! -d "/proc/$1" ] || [ "$(cut -d' ' -f3 "/proc/$1/stat")" = Z ]; }
T_MORE=$(now)

# ---- cache bound: -cache_max ---------------------------------------------
# three idle files (700 KiB) over a 256 KiB bound: trimmed at startup, least
# recently used first, until under the bound
echo "step: cache_max"
CB=/tmp/cb CBM=/tmp/cbase/main CBLOG=/tmp/apkg-cachemax.log
new_data $CB
old_file $CB/main/test/a.apkg 200 2001
old_file $CB/main/test/b.apkg 400 2002
old_file $CB/main/test/c.apkg 100 2003
apkg -no_self_update -no_ctrl -data $CB -base /tmp/cbase -cache_max 256K -min_free 0 > $CBLOG 2>&1 &
CBPID=$!
check "cache_max: mounted" wait_for 60 mounted $CBM
check "cache_max: trimmed at startup" wait_for 30 sh -c "grep 'cache over its bound: evicted 2 ' $CBLOG"
check "cache_max: least recently used evicted, under the bound" sh -c "
    ls -l $CB/main/test; [ ! -e $CB/main/test/a.apkg ] && [ ! -e $CB/main/test/b.apkg ] &&
    [ -e $CB/main/test/c.apkg ] && [ \$(find $CB/main -name '*.apkg' -exec du -k {} + | awk '{ s += \$1 } END { print s }') -le 256 ]"
# downloads trigger a trim (every min(256 MiB, cache_max / 16), at least
# 1 MiB): read a 7 MB package; it is in use, so it stays though over the bound
old_file $CB/main/test/d.apkg 400 2004
echo "step: cache_max: read dev-libs.openssl.libs"
check "cache_max: read a package through the mount" sh -c "
    cd $CBM/dev-libs.openssl.libs/ && find . -type f -exec cat {} + > /dev/null"
T_READ=$(now)
SSL=$(find $CB/main -name 'dev-libs.openssl.libs.*.apkg')
check "cache_max: downloads trigger a trim" wait_for 30 sh -c "
    [ \$(grep -c 'cache over its bound: evicted' $CBLOG) -ge 2 ] && [ ! -e $CB/main/test/c.apkg ] && [ ! -e $CB/main/test/d.apkg ]"
check "cache_max: package used in the last minute kept over the bound" sh -c "
    [ -n '$SSL' ] && [ -e '$SSL' ] && [ \$(du -k '$SSL' | cut -f1) -gt 256 ]"
echo "       cache: $(cache_kib $CB/main) KiB; $(grep 'cache over its bound' $CBLOG | tail -1)"
# the rest of this test, once the package is idle for a minute, comes after
# the next ones

# ---- cache bound: -min_free -------------------------------------------------
# a 1 MiB tmpfs for the package files (the index stays outside), 700 KiB of
# idle files in it; a target of 300 KiB more free space than there is
echo "step: min_free"
MF=/tmp/mf MFLOG=/tmp/apkg-minfree.log
new_data $MF
mount -t tmpfs -o size=1024k tmpfs $MF/main
old_file $MF/main/test/a.apkg 200 2001
old_file $MF/main/test/b.apkg 400 2002
old_file $MF/main/test/c.apkg 100 2003
A0=$(avail_kib $MF/main)
echo "       $A0 KiB free on $MF/main, asking for $((A0 + 300)) KiB"
# an unreachable repository: nothing else writes there
apkg -no_self_update -no_ctrl -data $MF -base /tmp/mfbase -prefix http://127.0.0.1:1/ \
    -min_free 90 -min_free_max $((A0 + 300))K > $MFLOG 2>&1 &
MFPID=$!
check "min_free: mounted" wait_for 60 mounted /tmp/mfbase/main
check "min_free: trimmed at startup" wait_for 30 grep -q 'cache over its bound: evicted' $MFLOG
check "min_free: least recently used evicted, free space restored" sh -c "
    df -Pk $MF/main; ls -l $MF/main/test; [ ! -e $MF/main/test/a.apkg ] && [ ! -e $MF/main/test/b.apkg ] &&
    [ -e $MF/main/test/c.apkg ] && [ \$(df -Pk $MF/main | awk 'NR == 2 { print \$4 }') -ge $((A0 + 300)) ]"
stop $MFPID /tmp/mfbase/main
umount $MF/main
rm -rf $MF /tmp/mfbase

# ---- per-uid fairness of the FUSE workers -----------------------------------
# The repository accepts connections and never answers: reads of uncached
# packages block. An unprivileged user starts 80 of them. Requests that
# wait for the network get at most half of the 64 workers there may be, and
# one uid at most 3/4 of that share (24; the rest of its requests are
# queued), so root's reads of cached packages are still answered at once.
echo "step: fairness"
FD=/tmp/fair FM=/tmp/fbase/main FLOG=/tmp/apkg-fair.log
new_data $FD
for p in $PKG0_CACHE $PKG1_CACHE; do mkdir -p "$(dirname $FD/main/$p)" && cp $DATA/main/$p $FD/main/$p; done
# the handlers' unusual sleep time tells them apart
setsid nc -lk -p 8099 -e sleep 597 > /dev/null 2>&1 &
NCPID=$!
release() { kill "$NCPID" 2> /dev/null; pkill -f 'sleep 597'; }
apkg -no_self_update -no_ctrl -data $FD -base /tmp/fbase -prefix http://127.0.0.1:8099/ -min_free 0 > $FLOG 2>&1 &
FPID=$!
check "fair: mounted" wait_for 60 mounted $FM
sed "s#$M/#$FM/#" /test/expected.sha256 | grep -e " $FM/$PKG0/" -e " $FM/$PKG1/" > /tmp/fair.sha256
check "fair: cached packages read without the repository" timeout 60 sha256sum -c -s /tmp/fair.sha256
apkg-ctl -base /tmp/fbase -platform linux.amd64 packages app- | cut -f1 | head -80 > /tmp/fair.pkgs
check "fair: 80 uncached packages to read" sh -c "[ \$(wc -l < /tmp/fair.pkgs) -eq 80 ]"
T0=$(nthreads $FPID)
rm -f /tmp/fair.done
as_user "for p in \$(cat /tmp/fair.pkgs); do (ls $FM/\$p/ > /dev/null 2>&1; echo \$p >> /tmp/fair.done) & done; wait" &
USERPID=$!
# every worker the user may have is busy waiting for the repository
check "fair: the user's reads hold their share of workers" wait_for 60 sh -c "[ \$(ls /proc/$FPID/task | wc -l) -ge $((T0 + 16)) ]"
echo "       daemon threads: $T0 before, $(nthreads $FPID) with the user's reads waiting"
drop_caches
cat > /tmp/fair-root.sh << EOF
max=0
for f in \$(cut -d' ' -f3 /tmp/fair.sha256); do
    t0=\$(cut -d' ' -f1 /proc/uptime)
    stat "\$f" > /dev/null && cat "\$f" > /dev/null || exit 1
    t1=\$(cut -d' ' -f1 /proc/uptime)
    max=\$(awk "BEGIN { d = \$t1 - \$t0; print ((d > \$max) ? d : \$max) }")
done
echo "slowest stat and read of a cached file: \${max}s"
sha256sum -c -s /tmp/fair.sha256 && awk "BEGIN { exit !(\$max < 1) }"
EOF
check "fair: root's reads answered meanwhile, each under 1 s" timeout 60 sh /tmp/fair-root.sh
sed 's/^/       /' /tmp/check.out
check "fair: the user's reads were still waiting" sh -c "[ ! -s /tmp/fair.done ] && [ \$(ls /proc/$FPID/task | wc -l) -ge $((T0 + 16)) ]"
# about 24 workers busy for the user, one reading, the 8 base ones; without
# the cap the user would hold all 64
check "fair: the user's share is capped (3/4 of the 32 for the network)" sh -c "[ \$(ls /proc/$FPID/task | wc -l) -le $((T0 + 26)) ]"
release
check "fair: queued requests answered once the repository fails" wait_for 90 sh -c "[ \$(wc -l < /tmp/fair.done) -eq 80 ]"
wait $USERPID 2> /dev/null
check "fair: status says the repository is unreachable" status_is -base /tmp/fbase -- repository unreachable
check "fair: extra workers leave when idle" wait_for 90 sh -c "[ \$(ls /proc/$FPID/task | wc -l) -le $T0 ]"
echo "       daemon threads: $(nthreads $FPID)"
stop $FPID $FM
rm -rf $FD /tmp/fbase /tmp/fair-root.sh

# ---- cache bound: -cache_max, continued ---------------------------------------
# the package read above, idle for a minute, goes too on the next trim
# (SIGHUP runs one)
echo "step: cache_max: idle package evicted"
while awk "BEGIN { exit !($(now) - $T_READ < 62) }"; do sleep 1; done
hup_trimmed() { kill -HUP $CBPID; sleep 5; [ ! -e "$SSL" ] && [ "$(cache_kib $CB/main)" -le 256 ]; }
check "cache_max: idle package evicted, cache back under the bound" wait_for 60 hup_trimmed
stop $CBPID $CBM
rm -rf $CB /tmp/cbase
echo "step: more daemons: $(awk "BEGIN { print $(now) - $T_MORE }") s"

# ---- bad state: live mount, SIGKILL, aborted connection -------------------
check "state: a second daemon refuses the live mount" sh -c "
    if timeout 60 apkg -no_self_update -no_ctrl -data $DATA -base /pkg > /tmp/apkg-2nd.log 2>&1; then exit 1; fi
    grep -q 'already mounted' /tmp/apkg-2nd.log || { cat /tmp/apkg-2nd.log; false; }"
PID=$(apkg_pid 0)
kill -TERM "$PID"; wait_for 30 gone "$PID"; wait "$PID" 2>/dev/null

# overlay mode: FUSE on /pkg/.main-ro, overlayfs on /pkg/main
mkdir -p /pkg/.main-rw
LOG=/tmp/apkg-overlay.log
RO=/pkg/.main-ro
apkg -no_self_update -no_ctrl -data $DATA -base /pkg > $LOG 2>&1 &
ovmounted() { grep -q " $M overlay" /proc/mounts && mounted $RO; }
check "overlay: FUSE on $RO, overlay on $M" wait_for 120 ovmounted
check "overlay: file contents" sha256sum -c -s /test/expected.sha256
check "overlay: apkg-ctl asks $RO under the overlay" sh -c "apkg-ctl packages $PKG0_SHORT | grep -q '^$PKG0$TAB'"
PID=$(apkg_pid 0)
kill -KILL "$PID"; wait "$PID" 2>/dev/null
check "sigkill: FUSE mount left dead" sh -c "! stat $RO > /dev/null 2>&1"
apkg -no_self_update -no_ctrl -data $DATA -base /pkg >> $LOG 2>&1 &
# the kernel may still answer from its caches over the dead mount: wait for
# the new daemon's mount before reading
check "sigkill: restart over the dead mounts serves again" wait_for 120 sh -c "
    [ \$(grep -c 'filesystem mounted' $LOG) -ge 2 ] && sha256sum -c -s /test/expected.sha256"
check "sigkill: dead mounts detached, not stacked" sh -c "
    grep -E ' ($M|$RO) ' /proc/mounts; tail -8 $LOG
    [ \$(grep -c ' $M ' /proc/mounts) -eq 1 ] && [ \$(grep -c ' $M overlay' /proc/mounts) -eq 1 ] &&
    [ \$(grep -c ' $RO fuse' /proc/mounts) -eq 1 ] &&
    grep -q 'dead mount' $LOG && grep -q 'detaching the overlay' $LOG"

PID=$(apkg_pid 0)
CONN=$(grep " $RO " /proc/self/mountinfo | awk '{print $3}' | cut -d: -f2)
grep -q fusectl /proc/mounts || mount -t fusectl fusectl /sys/fs/fuse/connections 2>/dev/null
if [ -n "$CONN" ] && [ -e "/sys/fs/fuse/connections/$CONN/abort" ]; then
    echo 1 > "/sys/fs/fuse/connections/$CONN/abort"
    check "abort: daemon exits when its connection is aborted" wait_for 30 gone "$PID"
    wait "$PID" 2>/dev/null
    check "abort: logged" log_has "FUSE connection lost"
    check "abort: overlay and FUSE mount removed" sh -c "! grep -qE ' ($M|$RO) ' /proc/mounts"
else
    fail "abort: no /sys/fs/fuse/connections/$CONN/abort (fusectl)"
fi
rm -rf /pkg/.main-rw /pkg/.main-work

# ---- shutdown ---------------------------------------------------------------
LOG=/tmp/apkg-final.log
apkg -no_self_update -no_ctrl -data $DATA -base /pkg > $LOG 2>&1 &
check "root: mounted again" wait_for 120 mounted $M
kill -TERM "$(apkg_pid 0)"
check "root: unmounted on SIGTERM" wait_for 30 sh -c "! grep -q ' $M fuse' /proc/mounts"
check "root: daemon exited" wait_for 30 sh -c "! pidof apkg"
end
