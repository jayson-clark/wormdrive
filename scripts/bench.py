#!/usr/bin/env python3
"""End-to-end benchmarks: two real daemons on localhost, driven from outside.

    cargo build --release && scripts/bench.py --out new.json [--compare old.json]
    scripts/bench.py --bin <other checkout>/target/release --out old.json
    scripts/bench.py --only save,gc

Everything runs in a temporary directory, with its own config and data. Nothing here
depends on wormdrive's internals, so one script measures any two builds. Lower is
better for every number.
"""
import argparse, json, os, random, shutil, socket, sqlite3, statistics, subprocess, sys, tempfile, threading, time
from pathlib import Path

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--bin", default=str(Path(__file__).resolve().parent.parent / "target/release"))
ap.add_argument("--out")
ap.add_argument("--compare")
ap.add_argument("--only", default="")
ap.add_argument("--repeat", type=int, default=1, help="run everything this often and keep the median")
ap.add_argument("--dir", default=None)
args = ap.parse_args()
BIN = Path(args.bin).resolve()
ONLY = set(filter(None, args.only.split(",")))
results = {}


def record(name, value, unit):
    results.setdefault(name, {"unit": unit, "runs": []})["runs"].append(value)
    print(f"  {name:<34} {value:>10.1f} {unit}", flush=True)


def wait(what, f, timeout=180, step=0.005):
    t = time.monotonic()
    while time.monotonic() - t < timeout:
        if f():
            return time.monotonic() - t
        time.sleep(step)
    raise TimeoutError(what)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Dev:
    def __init__(self, base, name):
        self.name, self.home, self.proc = name, base / name, None
        self.dir = self.home / "folder"
        for d in ("config", "data"):
            (self.home / d).mkdir(parents=True)
        self.port = free_port(socket.SOCK_DGRAM)
        (self.home / "config/config.toml").write_text(
            f'[device]\nname = "{name}"\nport = {self.port}\nmdns = false\n[network]\nmode = "lan-only"\n'
            "[guard]\nfiles = 10000000\nmb = 1000000\n"
        )
        self.env = {
            **os.environ,
            "WORMDRIVE_DATA_DIR": str(self.home / "data"),
            "WORMDRIVE_CONFIG_DIR": str(self.home / "config"),
            "WORMDRIVE_TAILSCALE": "off",
            "HOME": str(self.home),
            "GIT_CONFIG_NOSYSTEM": "1",
        }

    def worm(self, *a, **kw):
        return subprocess.run([BIN / "worm", *a], env=self.env, check=True, capture_output=True, text=True, **kw).stdout

    def start(self):
        log = open(self.home / "daemon.log", "a")
        self.proc = subprocess.Popen([BIN / "wormdrived"], env=self.env, stdout=log, stderr=log)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait()
            self.proc = None

    def rss_mb(self):
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(self.proc.pid)])) / 1024

    def cpu_s(self):
        t = subprocess.check_output(["ps", "-o", "cputime=", "-p", str(self.proc.pid)], text=True).strip()
        m, s = t.split(":")[-2:]
        return int(m) * 60 + float(s)

    def index_mb(self, free=True):
        """The index's size on disk, or without the free pages SQLite keeps for reuse."""
        if free:
            return sum(f.stat().st_size for f in (self.home / "data/folders").rglob("index.db*")) / 1e6
        total = 0
        for f in (self.home / "data/folders").rglob("index.db"):
            db = sqlite3.connect(f)
            pages, unused, size = (db.execute(f"PRAGMA {x}").fetchone()[0] for x in ("page_count", "freelist_count", "page_size"))
            total += (pages - unused) * size
            db.close()
        return total / 1e6

    def git(self, *a, cwd=None):
        subprocess.run(
            ["git", "-c", "user.name=b", "-c", "user.email=b@b", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *a],
            cwd=cwd or self.dir, env=self.env, check=True, capture_output=True,
        )


class Pair:
    """Two paired devices, A (the creator) and B."""

    def __init__(self, base, fill=None):
        self.a, self.b = Dev(base, "a"), Dev(base, "b")
        self.a.dir.mkdir()
        if fill:
            fill(self.a.dir)
        self.a.worm("folder", "create", str(self.a.dir))
        tcp = free_port(socket.SOCK_STREAM)
        p = subprocess.Popen([BIN / "worm", "pair", "--port", str(tcp)], env=self.a.env, stdout=subprocess.PIPE, text=True)
        code = next(l.split()[2] for l in p.stdout if l.strip().startswith("worm join "))
        self.b.worm("join", code, "--from", f"127.0.0.1:{tcp}", "--to", str(self.b.dir))
        p.stdout.read()
        p.wait()

    def start(self):
        self.a.start()
        self.b.start()
        (self.a.dir / "ready").write_text("x")
        wait("the pair to sync", lambda: (self.b.dir / "ready").exists(), 300)

    def stop(self):
        self.a.stop()
        self.b.stop()


def count_files(d):
    return sum(len(f) for _, _, f in os.walk(d))


def tree(d, n, per_dir=50):
    for i in range(n):
        p = d / f"d{i // (per_dir * 20)}/s{i // per_dir}"
        if i % per_dir == 0:
            p.mkdir(parents=True, exist_ok=True)
        (p / f"f{i}.txt").write_text(f"file {i}\n" * 20)


def latencies(pair, n, gap=0.03):
    """Save on A, until B has it."""
    out = []
    for i in range(n):
        body = f"save {i} {random.random()}"
        dst = pair.b.dir / "src.rs"
        t = time.monotonic()
        (pair.a.dir / "src.rs").write_text(body)

        def there():
            try:
                return dst.read_text() == body
            except OSError:
                return False

        wait("a save", there, 60, 0.0005)
        out.append((time.monotonic() - t) * 1000)
        time.sleep(gap)
    return out


def pct(v, q):
    return statistics.quantiles(v, n=100)[q - 1]


# ---- benchmarks ----


def bench_scan(base):
    """Scanning: 100k small files (first time and unchanged), 100 of 30 MB, and one of 2 GB."""
    d = Dev(base, "a")
    small, mid, big = base / "small", base / "mid", base / "big"
    tree(small, 100_000)
    mid.mkdir()
    big.mkdir()
    for i in range(100):
        (mid / f"b{i}").write_bytes(random.Random(i).randbytes(30_000_000))
    with open(big / "one", "wb") as f:
        for i in range(20):
            f.write(random.Random(1000 + i).randbytes(100_000_000))

    def scan(p):
        t = time.monotonic()
        proc = subprocess.Popen([BIN / "worm", "scan", str(p)], env=d.env, stdout=subprocess.DEVNULL)
        _, st, ru = os.wait4(proc.pid, 0)
        assert st == 0
        return (time.monotonic() - t) * 1000, ru.ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024)

    record("scan.first_100k", scan(small)[0], "ms")
    time.sleep(2.5)  # racy rows settle
    scan(small)
    record("scan.unchanged_100k", min(scan(small)[0] for _ in range(3)), "ms")
    ms, mb = scan(mid)
    record("scan.100_files_of_30mb", ms, "ms")
    record("scan.100_files_of_30mb_peak", mb, "MB")
    record("scan.one_2gb_file", scan(big)[0], "ms")


def bench_first(base):
    """A first sync of 10k small files to an empty device; memory afterwards and after a restart."""
    p = Pair(base, lambda d: tree(d, 10_000))
    p.a.start()
    time.sleep(3)
    n = count_files(p.a.dir)
    t = time.monotonic()
    p.b.start()
    wait("first sync", lambda: count_files(p.b.dir) >= n, 300, 0.05)
    record("first_sync.10k_files", (time.monotonic() - t) * 1000, "ms")
    time.sleep(3)
    record("first_sync.rss_receiver", p.b.rss_mb(), "MB")
    p.b.stop()
    p.b.start()
    time.sleep(6)
    record("restart.rss", p.b.rss_mb(), "MB")
    c = p.b.cpu_s()
    time.sleep(20)
    record("idle.cpu_per_20s", (p.b.cpu_s() - c) * 1000, "ms")
    p.stop()


def bench_save(base):
    """Save → other device: alone, and during an npm install."""
    p = Pair(base)
    p.start()
    latencies(p, 10)
    v = latencies(p, 100)
    record("save.p50", pct(v, 50), "ms")
    record("save.p95", pct(v, 95), "ms")

    # An install: many packages, each with its own ignore file.
    (p.a.dir / "package.json").write_text("{}")
    time.sleep(1)
    stop = threading.Event()

    def install():
        i = 0
        while not stop.is_set() and i < 4000:
            d = p.a.dir / f"node_modules/p{i}/lib"
            d.mkdir(parents=True)
            (d.parent / "package.json").write_text("{}")
            (d.parent / ".gitignore").write_text("build\n")
            for j in range(8):
                (d / f"{j}.js").write_text("x" * 500)
            i += 1
            time.sleep(0.0005)

    th = threading.Thread(target=install)
    th.start()
    time.sleep(0.5)
    v = latencies(p, 25)
    stop.set()
    th.join()
    record("save.during_npm_install_p50", pct(v, 50), "ms")
    record("save.during_npm_install_max", max(v), "ms")
    p.stop()


def bench_big(base):
    """A 512 MB file, then a small edit to it, then 20 more; the index afterwards."""
    p = Pair(base)
    p.start()
    size = 512 * 1024 * 1024
    src, dst = p.a.dir / "big.bin", p.b.dir / "big.bin"
    tmp = base / "big.tmp"
    with open(tmp, "wb") as f:
        r = random.Random(1)
        for _ in range(size // (16 * 1024 * 1024)):
            f.write(r.randbytes(16 * 1024 * 1024))
    t = time.monotonic()
    os.rename(tmp, src)
    wait("big file", lambda: dst.exists() and dst.stat().st_size == size, 300)
    record("big.first_512mb", (time.monotonic() - t) * 1000, "ms")
    time.sleep(3)

    def edit(i):
        at, mark = 100_000_000 + i * 1_000_000, f"edit {i:08}".encode()
        with open(src, "r+b") as f:
            f.seek(at)
            f.write(mark)

        def there():
            with open(dst, "rb") as f:
                f.seek(at)
                return f.read(len(mark)) == mark

        return wait("an edit", there, 120, 0.002) * 1000

    v = [edit(i) for i in range(8)]
    record("big.small_edit_p50", statistics.median(v), "ms")
    for i in range(8, 28):
        edit(i)
    time.sleep(2)
    p.stop()
    record("big.index_after_28_edits", p.b.index_mb(), "MB")
    # Superseded records go a minute after a start, once the devices have compared notes.
    p.start()
    time.sleep(80)
    p.stop()
    record("big.index_in_use_compacted", p.b.index_mb(free=False), "MB")


def bench_gc(base):
    """A repository of 4000 loose objects: first sync, then `git gc` on A until B has the same."""
    p = Pair(base)
    p.start()
    d = p.a.dir / "repo"
    d.mkdir()
    p.a.git("init", "-q", cwd=d)
    for i in range(3990):
        (d / f"f{i}").write_text(f"object {i}")
    p.a.git("add", ".", cwd=d)
    p.a.git("commit", "-qm", "one", cwd=d)
    obj = p.b.dir / "repo/.git/objects"
    head = p.b.dir / "repo/.git/refs/heads"

    def loose(o):
        return sum(len(list(x.iterdir())) for x in o.iterdir() if len(x.name) == 2) if o.exists() else 0

    n = loose(p.a.dir / "repo/.git/objects")
    t = time.monotonic()
    wait("the repo", lambda: head.exists() and any(head.iterdir()) and loose(obj) >= n, 300, 0.05)
    record("git.first_sync_4k_objects", (time.monotonic() - t) * 1000, "ms")
    time.sleep(4)
    p.a.git("gc", "-q", "--prune=now", cwd=d)
    t = time.monotonic()
    wait("the gc", lambda: loose(obj) == 0, 300, 0.05)
    record("git.gc_4k_objects", (time.monotonic() - t) * 1000, "ms")
    p.b.git("fsck", "--strict", cwd=p.b.dir / "repo")
    p.stop()


BENCHES = {"scan": bench_scan, "first": bench_first, "save": bench_save, "big": bench_big, "gc": bench_gc}

for run in range(args.repeat):
    for name, f in BENCHES.items():
        if ONLY and name not in ONLY:
            continue
        print(f"{name}: {f.__doc__}", flush=True)
        base = Path(os.path.realpath(tempfile.mkdtemp(prefix=f"wd-bench-{name}-", dir=args.dir)))
        ok = False
        try:
            f(base)
            ok = True
        except Exception as e:
            print(f"  FAILED: {type(e).__name__}: {e}", flush=True)
            for log in base.glob("*/daemon.log"):
                print(f"--- {log.parent.name}\n" + "\n".join(log.read_text().splitlines()[-15:]))
        finally:
            subprocess.run(["pkill", "-f", str(BIN / "wormdrived")], check=False) if not ok else None
            shutil.rmtree(base, ignore_errors=True)

for r in results.values():
    r["value"] = statistics.median(r["runs"])
if args.out:
    Path(args.out).write_text(json.dumps(results, indent=1) + "\n")
if args.compare:
    old = json.loads(Path(args.compare).read_text())
    print(f"\n{'':<34} {'before':>10} {'after':>10}")
    for k, r in results.items():
        if k in old:
            a, b = old[k]["value"], r["value"]
            d = (b - a) / a * 100 if a else 0
            flag = "  worse" if d > 15 else "  better" if d < -15 else ""
            print(f"{k:<34} {a:>10.1f} {b:>10.1f} {r['unit']:<3} {d:>+6.0f}%{flag}")
