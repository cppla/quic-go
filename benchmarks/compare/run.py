#!/usr/bin/env python3
"""Run paired QUIC client benchmarks against the same upstream server."""

import argparse
import csv
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PREVIOUS = "v0.63.1-0.20261221085126-713ba981dd54"
PATH = "github.com/apernet/quic-go"
WORKLOADS = {"HandshakeClose", "Echo64", "Download1MiB", "Download8x128KiB",
             "Default1MiB", "H3RoundTrip", "H3RequestStream"}
LOSSES = {"Clean", "Burst", "AckGap", "TailClean", "Tail"}
RECOVERY = re.compile(r"recovery client=(\w+) case=(\w+) bytes=(\d+) dropped=(\d+) elapsed_us=(\d+)")


def run(*args, log=None):
    p = subprocess.run(args, cwd=HERE, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=600)
    if log:
        log.write_text(p.stdout)
    if p.returncode:
        raise SystemExit(p.stdout or f"{args[0]} failed with status {p.returncode}")
    return p.stdout


def binary(tmp, previous=False):
    exe = tmp / ("previous.test" if previous else "current.test")
    flags = []
    if previous:
        alt = tmp / "previous.mod"
        shutil.copyfile(HERE / "go.mod", alt)
        shutil.copyfile(HERE / "go.sum", alt.with_suffix(".sum"))
        flags.append(f"-modfile={alt}")
        run("go", "mod", "edit", *flags, f"-replace={PATH}=github.com/cppla/quic-go@{PREVIOUS}")
        run("go", "mod", "download", *flags, PATH)
    run("go", "test", "-c", "-mod=readonly", *flags, "-o", exe, ".")
    return exe


def source_id():
    digest = hashlib.sha256()
    for p in sorted(ROOT.rglob("*")):
        if p.suffix not in (".go", ".mod", ".sum") or "vendor" in p.parts:
            continue
        digest.update(p.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(p.read_bytes()).digest())
    return digest.hexdigest()


def parse(text, label, impl, trial, position):
    timings, recovery = [], []
    for line in text.splitlines():
        if not line.startswith(f"BenchmarkCompare/{impl}/"):
            continue
        fields = line.split()
        if len(fields) < 4:
            continue
        case = fields[0].split("/")[2].split("-")[0]
        metrics = {unit: float(value) for value, unit in zip(fields[2::2], fields[3::2])}
        timings.append({"round": trial, "order": position, "client": label, "case": case,
                        "samples": int(fields[1]), **metrics})
    for client, case, size, drops, us in RECOVERY.findall(text):
        if client == impl:
            recovery.append({"round": trial, "order": position, "client": label, "case": case,
                             "bytes": int(size), "dropped": int(drops), "elapsed_us": int(us)})
    for rows, names in ((timings, WORKLOADS), (recovery, LOSSES)):
        if len(rows) != len(names) or {row["case"] for row in rows} != names:
            raise SystemExit(f"Incomplete {label} results for round {trial}. Check raw logs.")
    return timings, recovery


def write_csv(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, list(dict.fromkeys(key for row in rows for key in row)))
        writer.writeheader()
        writer.writerows(rows)


def summarize(rows, clients, metrics):
    # Report the median of per-run statistics. Keep raw samples per round so
    # a reader can compare paired runs and inspect scheduling variability.
    for case in sorted({r["case"] for r in rows}):
        by_client = {}
        for name in clients:
            group = [r for r in rows if r["client"] == name and r["case"] == case]
            by_client[name] = {metric: statistics.median(r[metric] for r in group)
                               for metric in metrics if metric in group[0]}
        for name, values in by_client.items():
            key = metrics[0]
            ref = by_client["Official"][key]
            previous = by_client.get("Previous", {}).get(key)
            yield {"case": case, "client": name, **values,
                   "time_vs_official_pct": round(100 * (values[key] / ref - 1), 2),
                   "time_vs_previous_pct": round(100 * (values[key] / previous - 1), 2) if previous else ""}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--procs", type=int, default=4)
    parser.add_argument("--benchtime", default="1s")
    parser.add_argument("--previous", action="store_true", help="also build fork commit 713ba981dd54")
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    opts = parser.parse_args()
    if min(opts.rounds, opts.procs) < 1:
        parser.error("rounds and procs must be positive")
    out = opts.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    os.environ.update(GOWORK="off", GOMAXPROCS=str(opts.procs))
    meta = {"go": run("go", "version").strip(), "procs": opts.procs,
            "rounds": opts.rounds, "benchtime": opts.benchtime, "source_sha256": source_id(),
            "official": run("go", "list", "-mod=readonly", "-m", "github.com/quic-go/quic-go").strip(),
            "previous": PREVIOUS if opts.previous else None,
            "server": "official, separate process on loopback", "cpu": "client process"}
    (out / "environment.json").write_text(json.dumps(meta, indent=2) + "\n")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        exe = binary(tmp)
        run(exe, "-test.v", "-test.timeout=2m", log=out / "functional.log")
        variants = {"Fork": (exe, "Fork"), "Official": (exe, "Official")}
        if opts.previous:
            variants["Previous"] = (binary(tmp, True), "Fork")
        # Balance CPU temperature and order by cycling through all permutations.
        orders = itertools.cycle(itertools.permutations(variants))
        timings, recovery = [], []
        for trial in range(1, opts.rounds + 1):
            for position, label in enumerate(next(orders), 1):
                program, impl = variants[label]
                print(f"Round {trial}/{opts.rounds}  {label}", flush=True)
                text = run(program, "-test.v", "-test.timeout=5m",
                           f"-test.run=^TestRecovery$/^{impl}$",
                           f"-test.bench=^BenchmarkCompare$/^{impl}$",
                           "-test.benchmem", f"-test.benchtime={opts.benchtime}",
                           log=out / f"{trial:02d}-{label}.log")
                a, b = parse(text, label, impl, trial, position)
                timings.extend(a)
                recovery.extend(b)
                write_csv(out / "timings.csv", timings)
                write_csv(out / "recovery.csv", recovery)
        write_csv(out / "median.csv", list(summarize(timings, variants,
                  ["ns/op", "MB/s", "cpu-ns/op", "p50-ns", "p95-ns", "p99-ns", "B/op", "allocs/op"])))
        write_csv(out / "recovery-median.csv", list(summarize(recovery, variants, ["elapsed_us", "dropped"])))
        if source_id() != meta["source_sha256"]:
            raise SystemExit("Source changed during the benchmark. Run again with a stable checkout.")
        print(out)


if __name__ == "__main__":
    main()
