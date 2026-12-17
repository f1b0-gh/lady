"""Synthetic Linux timing experiment. No project execution and no network."""

import argparse
import hashlib
import json
import math
import os
import resource
import secrets
import statistics
import tempfile
import time
from pathlib import Path

from placement import compare, partition, placement, require

TRAIN = 32
TEST = 256
LIMIT = 0.60
MS = 1_000_000
PERIOD = 40 * MS
FEATURES = ("delay", "cpu", "memory", "read", "total")
LOCAL = ("shared", "negative", "temporal")
SPLIT = ("partitioned", "dedicated")


def wait_until(target):
    while (delay := target - time.monotonic_ns()) > 0:
        time.sleep(delay / 1e9)


def private_work(bit, fd, start):
    # Both branches complete successfully. Only the amount of work varies.
    block = bytearray(1024 * 1024)
    wait_until(start)
    stop = start + (16 if bit else 1) * MS
    for i in range(8 if bit else 1):
        os.pwrite(fd, block[:4096], 4096 * i)
    os.fdatasync(fd)
    while time.monotonic_ns() < stop:
        block[:] = block[::-1]
        hashlib.sha256(block).digest()


def probe(fd, start):
    # Only public clock readings and the probe's own resources enter the predictor.
    wait_until(start)
    began = time.monotonic_ns()
    block = bytes(65536)
    for _ in range(96):
        hashlib.sha256(block).digest()
    cpu = time.monotonic_ns()
    buf = bytearray(1024 * 1024)
    buf.reverse()
    memory = time.monotonic_ns()
    for _ in range(16):
        os.pread(fd, 65536, 0)
    end = time.monotonic_ns()
    return [began - start, cpu - began, memory - cpu, end - memory, end - start]


def child(function, *args):
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(reader)
        try:
            result = function(*args)
            os.write(writer, json.dumps(result).encode())
        except (OSError, ValueError, RuntimeError):
            os._exit(1)
        os._exit(0)
    os.close(writer)
    return pid, reader


def finish(process):
    pid, reader = process
    try:
        _, status = os.waitpid(pid, 0)
        require(status == 0, "synthetic job failed")
        return json.loads(os.read(reader, 1024))
    finally:
        os.close(reader)


def trial(mode, bit, work, public, slot_ms):
    start = time.monotonic_ns() + 2 * MS
    job = child(private_work, bit if mode != "negative" else 0, work, start)
    if mode == "temporal":
        finish(job)
        slot = start + slot_ms * MS
        wait_until(slot)
        return finish(child(probe, public, slot))
    try:
        return finish(child(probe, public, start + 4 * MS))
    finally:
        finish(job)


def interval(count, n):
    # Wilson score interval for the locked predictor on independent session pairs.
    z = 1.959963984540054
    p = count / n
    center = p + z**2 / (2 * n)
    width = z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2))
    return [(center - width) / (1 + z**2 / n), (center + width) / (1 + z**2 / n)]


def score(labels, readings):
    require(len(labels) == len(readings) > TRAIN, "missing or incomplete sessions")
    require(all(i in (0, 1) for i in labels), "invalid private bit")
    require(
        all(len(row) == 2 and all(len(x) == len(FEATURES) for x in row) for row in readings),
        "incomplete probe measurements",
    )

    def correct(start, end, column, invert):
        return sum(
            int((a[column] > b[column]) != invert) == bit
            for bit, (a, b) in zip(labels[start:end], readings[start:end], strict=True)
        )

    _, column, invert = max(
        (correct(0, TRAIN, index, reverse), index, reverse)
        for index in range(len(FEATURES))
        for reverse in (False, True)
    )
    n = len(labels) - TRAIN
    hits = correct(TRAIN, None, column, invert)
    latencies = [x[-1] for pair in readings[TRAIN:] for x in pair]
    return {
        "feature": FEATURES[column],
        "inverted": invert,
        "test_sessions": n,
        "hits": hits,
        "accuracy": hits / n,
        "interval": interval(hits, n),
        "median_ns": statistics.median(latencies),
        "p95_ns": statistics.quantiles(latencies, n=100)[94],
    }


def decision(positive, negative, candidate, samples=TEST):
    if samples < TEST or any(
        row["test_sessions"] != samples for row in (positive, negative, candidate)
    ):
        return "inconclusive"
    if positive["interval"][0] <= LIMIT or not (
        1 - LIMIT < negative["interval"][0] <= 0.5 <= negative["interval"][1] < LIMIT
    ):
        return "inconclusive"
    low, high = candidate["interval"]
    if low > LIMIT or high < 1 - LIMIT:
        return "detectable"
    if low <= 1 - LIMIT or high >= LIMIT:
        return "inconclusive"
    return "within tolerance for this predictor"


def cost():
    total = 0
    for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN):
        usage = resource.getrusage(who)
        total += usage.ru_utime + usage.ru_stime
    return total


def experiment(mode, scratch, count, slot_ms):
    labels = [secrets.randbits(1) for _ in range(count)]
    start, cpu = time.monotonic(), cost()
    with tempfile.TemporaryFile(dir=scratch) as work, tempfile.TemporaryFile(dir=scratch) as public:
        public.write(bytes(65536))
        public.flush()
        readings = [
            [
                trial(mode, value, work.fileno(), public.fileno(), slot_ms)
                for value in (bit, 1 - bit)
            ]
            for bit in labels
        ]
    return {
        "labels": labels,
        "readings": readings,
        "score": score(labels, readings),
        "wall_seconds": time.monotonic() - start,
        "cpu_seconds": cost() - cpu,
    }


def local(args):
    os.sched_setaffinity(0, {args.cpu})
    result = {}
    for mode in LOCAL:
        result[mode] = experiment(mode, args.scratch, TRAIN + args.samples, args.slot_ms)
        print(mode, result[mode]["score"], flush=True)
    result["decision"] = decision(*(result[mode]["score"] for mode in LOCAL), samples=args.samples)
    result["slot_ms"] = args.slot_ms
    result["samples"] = args.samples
    result["cpu"] = args.cpu
    return result


def side(args):
    require(args.role in ("worker", "probe"), "select worker or probe")
    count = TRAIN + args.samples
    end = args.start_ms + 2 * count * PERIOD // MS

    def observe():
        if args.mode == "partitioned":
            return partition(args.scratch, args.group)
        return placement(args.role, args.start_ms, end)

    host = observe()
    start = time.monotonic_ns() + args.start_ms * MS - time.time_ns()
    require(start > time.monotonic_ns(), "missed experiment start")
    wait_until(start)
    cpu = cost()
    labels, readings = [], []
    with tempfile.TemporaryFile(dir=args.scratch) as file:
        file.write(bytes(65536))
        file.flush()
        fd = file.fileno()
        for index in range(count):
            times = [start + (2 * index + offset) * PERIOD for offset in range(2)]
            if args.role == "worker":
                bit = secrets.randbits(1)
                labels.append(bit)
                for moment, value in zip(times, (bit, 1 - bit), strict=True):
                    wait_until(moment)
                    require(time.monotonic_ns() - moment < 3 * MS, "missed workload slot")
                    private_work(value, fd, moment)
                    require(time.monotonic_ns() < moment + PERIOD, "workload overran slot")
            else:
                readings.append([probe(fd, moment + 4 * MS) for moment in times])
                for delay, *_, total in readings[-1]:
                    require(delay < 4 * MS and total < PERIOD - 4 * MS, "missed probe slot")
    require(host == observe(), "placement changed")
    return {
        "mode": args.mode,
        "role": args.role,
        "start_ms": args.start_ms,
        "placement": host,
        "cpu_seconds": cost() - cpu,
        "wall_seconds": (time.monotonic_ns() - start) / 1e9,
        "labels": labels,
        "readings": readings,
    }


def pair(worker, observer):
    require(worker["role"] == "worker" and observer["role"] == "probe", "wrong roles")
    require(
        worker["mode"] == observer["mode"] and worker["start_ms"] == observer["start_ms"],
        "unpaired runs",
    )
    compare(worker["mode"], observer["placement"], worker["placement"])
    require(len(worker["labels"]) == len(observer["readings"]) > TRAIN, "partial pair")
    require(
        all(
            0 <= row[0] < 4 * MS and row[0] <= row[-1] < PERIOD - 4 * MS
            for samples in observer["readings"]
            for row in samples
        ),
        "missed probe slot",
    )
    return worker["labels"], observer["readings"]


def hosts(worker, observer):
    require(worker["mode"] == "dedicated", "host holdout needs physical inventory")
    return {entry["placement"]["host"] for entry in (worker, observer)}


def join(args):
    controls, worker, observer = [
        json.loads(p.read_text()) for p in (args.controls, args.worker, args.probe)
    ]
    labels, readings = pair(worker, observer)
    if args.train:
        train_worker, train_observer = [json.loads(p.read_text()) for p in args.train]
        training, probes = pair(train_worker, train_observer)
        require(
            train_worker["mode"] == worker["mode"]
            and hosts(worker, observer).isdisjoint(hosts(train_worker, train_observer)),
            "training and test hosts must be distinct",
        )
        labels = training[:TRAIN] + labels[TRAIN:]
        readings = probes[:TRAIN] + readings[TRAIN:]
    result = score(labels, readings)
    positive, negative = [
        score(controls[key]["labels"], controls[key]["readings"]) for key in ("shared", "negative")
    ]
    return {
        "mode": worker["mode"],
        "separate_training_hosts": bool(args.train),
        "score": result,
        "decision": decision(positive, negative, result, controls.get("samples", TEST)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    for label, func in (("local", local), ("side", side), ("join", join)):
        command = commands.add_parser(label)
        command.set_defaults(run=func)
        command.add_argument("--output", type=Path, required=True)
        if label == "join":
            command.add_argument("--train", nargs=2, type=Path, metavar=("WORKER", "PROBE"))
            for key in ("controls", "probe", "worker"):
                command.add_argument("--" + key, type=Path, required=True)
        else:
            command.add_argument("--scratch", type=Path, required=True)
            command.add_argument("--samples", type=int, choices=(256, 512, 1024), default=TEST)
            if label == "local":
                command.add_argument("--cpu", type=int, required=True)
                command.add_argument("--slot-ms", type=int, choices=(22, 56), default=22)
            else:
                command.add_argument("--mode", choices=SPLIT, required=True)
                command.add_argument("--role", choices=("worker", "probe"), required=True)
                command.add_argument("--start-ms", type=int, required=True)
                command.add_argument("--group")
    args = parser.parse_args()
    require(not args.output.exists(), "preserve existing results")
    report = args.run(args)
    with args.output.open("x") as stream:
        json.dump(report, stream, sort_keys=True)
    if "decision" in report:
        print(report["decision"])


if __name__ == "__main__":
    main()
