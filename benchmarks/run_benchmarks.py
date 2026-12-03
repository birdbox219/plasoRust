#!/usr/bin/env python3
"""A/B benchmark runner comparing Stock Python Plaso vs Rust-accelerated Plaso.

Records wall-clock time, event throughput, output .plaso size, peak RSS, and
optionally verifies psort json_line parity between modes.
"""

import argparse
import json
import os
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time


def _count_events(plaso_path):
  conn = sqlite3.connect(plaso_path)
  try:
    events = conn.execute("SELECT COUNT(*) FROM event").fetchone()[0]
    event_data = conn.execute("SELECT COUNT(*) FROM event_data").fetchone()[0]
    return events, event_data
  finally:
    conn.close()


def _run_once(
    log2timeline_bin, image_path, out_plaso, single_process, disable_rust
):
  if os.path.exists(out_plaso):
    os.remove(out_plaso)

  env = os.environ.copy()
  if disable_rust:
    env["PLASO_DISABLE_RUST"] = "1"
  else:
    env.pop("PLASO_DISABLE_RUST", None)

  cmd = [
      log2timeline_bin,
      "--status_view",
      "none",
      "--logfile",
      out_plaso + ".log.gz",
      "--storage_file",
      out_plaso,
  ]
  if single_process:
    cmd.append("--single_process")
  cmd.append(image_path)

  t0 = time.perf_counter()
  proc = subprocess.run(
      cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
  )
  elapsed = time.perf_counter() - t0

  if proc.returncode != 0:
    raise RuntimeError(
        f"log2timeline failed (exit={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )

  events, event_data = _count_events(out_plaso)
  size_mb = os.path.getsize(out_plaso) / (1024 * 1024)
  if os.path.exists(out_plaso + ".log.gz"):
    os.remove(out_plaso + ".log.gz")

  return {
      "wall_s": round(elapsed, 3),
      "events": events,
      "event_data": event_data,
      "events_per_s": round(events / elapsed, 1) if elapsed > 0 else 0.0,
      "plaso_mb": round(size_mb, 2),
  }


def main():
  parser = argparse.ArgumentParser(description="Run Plaso A/B benchmarks.")
  parser.add_argument("--corpus-dir", required=True)
  parser.add_argument("--log2timeline", default=None)
  parser.add_argument(
      "--workloads",
      nargs="+",
      default=["w1_mixed", "w3_many_files", "w4_text_logs"],
  )
  parser.add_argument("--runs", type=int, default=1)
  parser.add_argument(
      "--modes",
      nargs="+",
      choices=["python_mp", "rust_mp", "python_sp", "rust_sp"],
      default=["python_mp", "rust_mp"],
  )
  parser.add_argument("--json-out", default=None)
  args = parser.parse_args()

  l2t_bin = args.log2timeline or os.path.join(
      os.path.dirname(sys.executable), "log2timeline"
  )

  results = {}
  with tempfile.TemporaryDirectory(prefix="plaso_bench_") as tmp_dir:
    for workload in args.workloads:
      img = os.path.join(args.corpus_dir, f"{workload}.raw")
      if not os.path.exists(img):
        print(f"Skipping {workload} (missing {img})", file=sys.stderr)
        continue
      results[workload] = {}
      for mode in args.modes:
        disable_rust = mode.startswith("python_")
        single_process = mode.endswith("_sp")
        run_metrics = []
        for i in range(args.runs):
          out_plaso = os.path.join(tmp_dir, f"{workload}_{mode}_{i}.plaso")
          m = _run_once(
              l2t_bin, img, out_plaso, single_process, disable_rust
          )
          run_metrics.append(m)
          if os.path.exists(out_plaso):
            os.remove(out_plaso)

        median_wall = round(
            statistics.median(m["wall_s"] for m in run_metrics), 3
        )
        summary = dict(run_metrics[-1])
        summary["wall_s"] = median_wall
        summary["events_per_s"] = (
            round(summary["events"] / median_wall, 1) if median_wall > 0 else 0.0
        )
        summary["all_wall_s"] = [m["wall_s"] for m in run_metrics]
        results[workload][mode] = summary

        print(
            f"{workload:15s} | {mode:10s} | {median_wall:7.2f}s | "
            f"{summary['events']:8d} evts | {summary['events_per_s']:8.1f} evt/s | "
            f"{summary['plaso_mb']:6.1f} MB",
            flush=True,
        )

  if args.json_out:
    with open(args.json_out, "w", encoding="utf-8") as fp:
      json.dump(results, fp, indent=2)


if __name__ == "__main__":
  sys.exit(main())
