#!/usr/bin/env python3
"""Many programs at once on a real `~/s` mount (macOS), every byte checked against a model.

    python3 scripts/stress-workspace.py zig-out/bin/sfs [seconds] [seed]

Several processes in each of three branch folders write, append, cut, flush, chmod, rename and delete
files that often have equal contents, so that sharing equal files replaces them underneath. Then
each file is compared through the mount, on disk, and through a new daemon, and Git's status by change
query is compared with one that looks at everything. Everything lives in one new folder under /tmp.
Only children with a deadline touch the mount, so a hang fails the run and never this program.
"""
import json, os, random, shutil, subprocess, sys, tempfile, time

def content(k):
    return random.Random(k).randbytes(500 + 37_000 * k)

def work(folder, seconds, seed, out):
    r = random.Random(seed)
    pool = [content(k) for k in range(7)]
    os.mkdir(folder)
    model, end, n, held = {}, time.monotonic() + seconds, 0, []
    def path(f): return os.path.join(folder, f)
    def check(f):
        with open(path(f), "rb") as h: got = h.read()
        want, mode = model[f]
        s = os.stat(path(f))
        assert got == bytes(want), f"{f}: {len(got)} bytes, want {len(want)}; differs"
        assert s.st_size == len(want) and s.st_mode & 0o777 == mode, f"{f}: size {s.st_size} mode {s.st_mode & 0o777:o}, want {len(want)} {mode:o}"
    while time.monotonic() < end:
        n += 1
        f = r.choice(sorted(model)) if model and r.random() < .7 else f"f{n}"
        op = r.random()
        if f not in model or op < .15:
            data = bytearray(r.choice(pool)); step = r.choice([len(data) or 1, 4096, 70_000])
            fd = os.open(path(f), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
            for at in range(0, len(data), step): os.pwrite(fd, data[at:at + step], at)
            mode = model[f][1] if f in model else 0o644
            if r.random() < .3: mode = r.choice([0o755, 0o644, 0o600]); os.fchmod(fd, mode)
            if r.random() < .3: os.fsync(fd)
            os.close(fd); model[f] = (data, mode)
        elif op < .45:
            data, mode = model[f]; more = r.randbytes(r.randrange(1, 9000)); at = r.choice([len(data), r.randrange(len(data) + 1)])
            fd = os.open(path(f), os.O_RDWR); os.pwrite(fd, more, at)
            if r.random() < .6: os.fsync(fd)
            if r.random() < .3: mode = r.choice([0o755, 0o644]); os.chmod(path(f), mode)
            data[at:at + len(more)] = more; os.close(fd); model[f] = (data, mode)
        elif op < .55:
            data, mode = model[f]; size = r.choice([0, len(data) // 2, len(data) + 100])
            os.truncate(path(f), size); model[f] = (data[:size] + bytes(max(0, size - len(data))), mode)
        elif op < .65:
            mode = r.choice([0o755, 0o644, 0o600]); os.chmod(path(f), mode); model[f] = (model[f][0], mode)
        elif op < .75:
            to = r.choice(sorted(model)) if r.random() < .5 else f"r{n}"
            if to != f: os.rename(path(f), path(to)); model[to] = model.pop(f)
        elif op < .80:
            os.unlink(path(f)); del model[f]
        elif op < .84: time.sleep(r.random() * 1.5)  # long enough for equal files to be shared
        else: check(f)
        if len(model) > 60:
            f = r.choice(sorted(model)); os.unlink(path(f)); del model[f]
    for f in model: check(f)
    import hashlib
    json.dump({"ops": n, "files": {f: [hashlib.sha256(d).hexdigest(), len(d), m] for f, (d, m) in model.items()}}, open(out, "w"))

def compare(folder, out):
    import hashlib
    want = json.load(open(out))["files"]
    have = sorted(os.listdir(folder)); have = [f for f in have if not f.startswith((".sfs-", "._"))]  # macOS may leave its own `._x` behind
    assert have == sorted(want), f"{folder}: names differ: {set(have) ^ set(want)}"
    for f, (h, n, m) in want.items():
        b = open(os.path.join(folder, f), "rb").read(); s = os.stat(os.path.join(folder, f))
        assert hashlib.sha256(b).hexdigest() == h and len(b) == n and s.st_mode & 0o777 == m, f"{folder}/{f} is wrong: {len(b)} bytes, want {n}"

def main():
    exe = os.path.abspath(sys.argv[1]); seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 30; seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    root = os.path.realpath(tempfile.mkdtemp(prefix="sfs-stress-", dir="/tmp")); home, mnt = root + "/home", root + "/s"
    env = {"PATH": os.environ["PATH"], "HOME": root, "SFS_HOME": home, "SFS_MOUNT": mnt, "TMPDIR": "/tmp", "GIT_CONFIG_NOSYSTEM": "1",
           **{f"GIT_{w}_{k}": v for w in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "t"), ("EMAIL", "t@example.invalid"))}}
    def run(*a, timeout=60, cwd=root):
        p = subprocess.run(a, env=env, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        assert p.returncode == 0, f"{a}: exit {p.returncode}\n{p.stdout}{p.stderr}"
        return p.stdout
    me = [sys.executable, os.path.abspath(__file__)]
    good = False
    try:
        run("sh", "-ec", "git init -q -b main app; cd app; mkdir d; for i in 1 2 3 4 5 6 7 8 9; do echo $i > d/$i; done; git add .; git commit -qm x")
        run(exe, "add", root + "/app", "--json")
        names = ["a", "b", "c"]
        for b in names: run("sh", "-ec", f"mkdir '{mnt}/app/{b}'")
        jobs = [(f"{b}/w{i}", f"{root}/{b}{i}.json") for b in names for i in range(3)]
        ps = [subprocess.Popen(me + ["--work", f"{mnt}/app/{d}", str(seconds), str(seed * 100 + i), o], env=env, stderr=subprocess.PIPE, text=True) for i, (d, o) in enumerate(jobs)]
        stop = time.monotonic() + seconds + 60
        while any(p.poll() is None for p in ps) and time.monotonic() < stop:
            for b in names: run("sh", "-ec", f"cd '{mnt}/app/{b}' && git status --porcelain > /dev/null")
            time.sleep(.5)
        for p in ps:
            _, err = p.communicate(timeout=max(1, stop - time.monotonic()))
            assert p.returncode == 0, err
        def status():
            for b in names:
                q = run("sh", "-ec", f"cd '{mnt}/app/{b}' && git status --porcelain -uall")
                full = run("sh", "-ec", f"cd '{mnt}/app/{b}' && export GIT_INDEX_FILE='{root}/index-{b}' && git read-tree HEAD && git -c core.fsmonitor=false status --porcelain -uall")
                assert q == full and q, f"{b}: status by change query differs"
        def same(at):
            for d, o in jobs: run(*me, "--compare", at(d), o)
        same(lambda d: f"{mnt}/app/{d}"); status()
        run(exe, "stop")
        dirs = {}
        for dp, dn, fn in os.walk(home):
            if os.path.basename(dp) == "upper": dirs[json.load(open(os.path.join(dp, "../branch.json")))["branch"]] = dp; dn[:] = []
        same(lambda d: f"{dirs[d.split('/')[0]]}/{d.split('/')[1]}")
        run(exe, "--json"); same(lambda d: f"{mnt}/app/{d}"); status()
        good = True
        print(f"{sum(json.load(open(o))['ops'] for _, o in jobs)} steps by {len(jobs)} programs, all as expected")
    finally:
        subprocess.run([exe, "stop"], env=env, capture_output=True, timeout=60, cwd=root)
        held = root in subprocess.run(["mount"], capture_output=True, text=True).stdout
        if held: print("still mounted:", root)
        elif good: shutil.rmtree(root)
        else: print("kept:", root)

if len(sys.argv) > 1 and sys.argv[1] == "--work": work(sys.argv[2], float(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
elif len(sys.argv) > 1 and sys.argv[1] == "--compare": compare(sys.argv[2], sys.argv[3])
else: main()
