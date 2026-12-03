#!/usr/bin/env python3
"""Deterministic forensic benchmark corpus builder for Plaso.

Builds reproducible ext4 disk images from real forensic artifacts in test_data/:
  - w1_mixed:     160 MB mixed forensic image (~188k events)
  - w2_high_evt:  320 MB Registry + EVTX stress image (~560k events)
  - w3_many_files: 120 MB image with 10,000 small regular files (dfVFS/filestat stress)
  - w4_text_logs:  64 MB text-log heavy image (setupapi + syslog + macos_launchd)
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_DATA = os.path.join(REPO_ROOT, "test_data")


def _deterministic_bytes(seed_str, size):
  """Generate deterministic pseudo-random bytes that don't match known magic."""
  out = bytearray(b"PLASO_BENCH_NOISE_")
  counter = 0
  while len(out) < size:
    out.extend(hashlib.sha256(f"{seed_str}:{counter}".encode()).digest())
    counter += 1
  return bytes(out[:size])


def _make_ext4_image(src_dir, dst_img, size_str):
  """Build an ext4 image from src_dir using mke2fs -d (no root required)."""
  if os.path.exists(dst_img):
    os.remove(dst_img)
  mke2fs = shutil.which("mke2fs") or "/sbin/mke2fs"
  cmd = [
      mke2fs,
      "-t",
      "ext4",
      "-d",
      src_dir,
      "-m",
      "0",
      "-q",
      dst_img,
      size_str,
  ]
  subprocess.run(cmd, check=True)


def build_w1_mixed(out_dir):
  """W1: Balanced realistic forensic disk image (~188k events)."""
  root = os.path.join(out_dir, "w1_mixed_root")
  img = os.path.join(out_dir, "w1_mixed.raw")
  if os.path.exists(root):
    shutil.rmtree(root)

  for sub in [
      "Windows/System32/config",
      "Windows/System32/winevt/Logs",
      "Windows/System32/sru",
      "Users/alice/AppData",
      "var/log",
      "usr/share/data",
  ]:
    os.makedirs(os.path.join(root, sub), exist_ok=True)

  copies = [
      ("MFT", "MFT"),
      ("SYSTEM", "Windows/System32/config/SYSTEM"),
      ("SOFTWARE", "Windows/System32/config/SOFTWARE"),
      ("evtx/System.evtx", "Windows/System32/winevt/Logs/System.evtx"),
      ("evtx/System.evtx", "Windows/System32/winevt/Logs/Security.evtx"),
      ("evtx/System.evtx", "Windows/System32/winevt/Logs/Application.evtx"),
      ("SRUDB.dat", "Windows/System32/sru/SRUDB.dat"),
      ("firefox/firefox_25_places.sqlite", "Users/alice/AppData/places.sqlite"),
      ("firefox/places118.sqlite", "Users/alice/AppData/places118.sqlite"),
      ("chrome/History-59.0.3071.86", "Users/alice/AppData/History"),
      ("macos_launchd.log", "var/log/macos_launchd.log"),
      ("setupapi.dev.log", "var/log/setupapi.dev.log"),
  ]
  for src, dst in copies:
    shutil.copy2(os.path.join(TEST_DATA, src), os.path.join(root, dst))

  for d in range(20):
    dd = os.path.join(root, "usr/share/data", f"dir_{d:02d}")
    os.makedirs(dd, exist_ok=True)
    for f in range(100):
      with open(os.path.join(dd, f"file_{f:03d}.dat"), "wb") as fp:
        fp.write(_deterministic_bytes(f"w1:{d}:{f}", 284))

  _make_ext4_image(root, img, "160M")
  shutil.rmtree(root)
  return img


def build_w2_high_event(out_dir):
  """W2: Registry + EVTX high-event stress image (~560k events)."""
  root = os.path.join(out_dir, "w2_high_evt_root")
  img = os.path.join(out_dir, "w2_high_evt.raw")
  if os.path.exists(root):
    shutil.rmtree(root)

  os.makedirs(os.path.join(root, "Windows/System32/config"), exist_ok=True)
  os.makedirs(os.path.join(root, "Windows/System32/winevt/Logs"), exist_ok=True)

  for i in range(3):
    shutil.copy2(
        os.path.join(TEST_DATA, "SOFTWARE"),
        os.path.join(root, f"Windows/System32/config/SOFTWARE_{i}"),
    )
    shutil.copy2(
        os.path.join(TEST_DATA, "SYSTEM"),
        os.path.join(root, f"Windows/System32/config/SYSTEM_{i}"),
    )
  for i in range(10):
    shutil.copy2(
        os.path.join(TEST_DATA, "evtx/System.evtx"),
        os.path.join(root, f"Windows/System32/winevt/Logs/Log_{i:02d}.evtx"),
    )

  _make_ext4_image(root, img, "260M")
  shutil.rmtree(root)
  return img


def build_w3_many_files(out_dir):
  """W3: 10,000 small files across 100 directories (dfVFS + filestat stress)."""
  root = os.path.join(out_dir, "w3_many_files_root")
  img = os.path.join(out_dir, "w3_many_files.raw")
  if os.path.exists(root):
    shutil.rmtree(root)

  for d in range(100):
    dd = os.path.join(root, "data", f"dir_{d:03d}")
    os.makedirs(dd, exist_ok=True)
    for f in range(100):
      with open(os.path.join(dd, f"f_{f:03d}.bin"), "wb") as fp:
        fp.write(_deterministic_bytes(f"w3:{d}:{f}", 128))

  _make_ext4_image(root, img, "120M")
  shutil.rmtree(root)
  return img


def build_w4_text_logs(out_dir):
  """W4: Text-log heavy workload (setupapi + repeated syslog)."""
  root = os.path.join(out_dir, "w4_text_logs_root")
  img = os.path.join(out_dir, "w4_text_logs.raw")
  if os.path.exists(root):
    shutil.rmtree(root)

  log_dir = os.path.join(root, "var/log")
  os.makedirs(log_dir, exist_ok=True)

  shutil.copy2(
      os.path.join(TEST_DATA, "setupapi.dev.log"),
      os.path.join(log_dir, "setupapi.dev.log"),
  )
  shutil.copy2(
      os.path.join(TEST_DATA, "setupapi.dev.log"),
      os.path.join(log_dir, "setupapi.dev.2.log"),
  )
  shutil.copy2(
      os.path.join(TEST_DATA, "macos_launchd.log"),
      os.path.join(log_dir, "macos_launchd.log"),
  )

  with open(os.path.join(TEST_DATA, "syslog", "syslog"), "rb") as fp:
    syslog_sample = fp.read()
  with open(os.path.join(log_dir, "syslog"), "wb") as fp:
    for _ in range(400):
      fp.write(syslog_sample)

  _make_ext4_image(root, img, "48M")
  shutil.rmtree(root)
  return img


WORKLOADS = {
    "w1_mixed": build_w1_mixed,
    "w2_high_evt": build_w2_high_event,
    "w3_many_files": build_w3_many_files,
    "w4_text_logs": build_w4_text_logs,
}


def main():
  parser = argparse.ArgumentParser(description="Build Plaso benchmark images.")
  parser.add_argument(
      "--output-dir",
      required=True,
      help="Directory where .raw benchmark images will be written.",
  )
  parser.add_argument(
      "--workloads",
      nargs="+",
      choices=list(WORKLOADS.keys()) + ["all"],
      default=["all"],
      help="Workloads to build.",
  )
  args = parser.parse_args()
  os.makedirs(args.output_dir, exist_ok=True)

  selected = list(WORKLOADS.keys()) if "all" in args.workloads else args.workloads
  for name in selected:
    path = WORKLOADS[name](args.output_dir)
    size_mb = os.path.getsize(path) / (1024 * 1024)
    print(f"Built {name:15s} -> {path} ({size_mb:.1f} MB)")


if __name__ == "__main__":
  sys.exit(main())
