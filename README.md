Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
https://play.google.com/store/apps/details?id=com.scopely.monopolygo#!/us
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""One-way-in, no-way-out deterministic ingestion engine bound by the Ten Commandments."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")
TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
SPDX_ID_RE = re.compile(r"^[A-Za-z0-9.+-]+$")

ALLOWED_SOURCES = frozenset(
    {
        "node-1",
        "node-2",
        "canonical-diode",
        "global-news-feed",
        "regional-collector",
    }
)
GENESIS_HASH = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_no_symlinks_in_tree(base_dir: Path, rel_path: Path) -> None:
    """Commandment II: Reject symlinks on base_dir and every intermediate path component before resolve()."""
    if base_dir.is_symlink():
        raise RuntimeError(f"VIOLATION [II]: Base directory is a symlink: {base_dir}")
    current = base_dir
    for part in rel_path.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError(f"VIOLATION [II]: Symlink detected in path: {current}")


def assert_no_way_out_egress() -> None:
    """Commandment VII: Verify outbound network egress is disabled at runtime."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 9))
        sock.close()
        raise RuntimeError("VIOLATION [VII]: Outbound network route exists; no-way-out invariant broken.")
    except OSError:
        pass


def verify_and_load_ledger(ledger_path: Path, ledger_sha_path: Path) -> tuple[str, set[str]]:
    """Commandment IX & VI: Verify LEDGER.sha256 and validate the append-only hash chain."""
    prev_chain_hash = GENESIS_HASH
    seen_record_hashes: set[str] = set()

    if ledger_path.is_symlink() or ledger_sha_path.is_symlink():
        raise RuntimeError("VIOLATION [II]: Ledger or ledger checksum file is a symlink.")

    if not ledger_path.exists():
        if ledger_sha_path.exists():
            raise RuntimeError("VIOLATION [IX]: LEDGER.sha256 exists without LEDGER.jsonl.")
        return prev_chain_hash, seen_record_hashes

    if not ledger_path.is_file():
        raise RuntimeError("VIOLATION [II]: LEDGER.jsonl is not a regular file.")

    if not ledger_sha_path.is_file():
        raise RuntimeError("VIOLATION [IX]: Missing companion LEDGER.sha256 authority.")

    expected_ledger_digest = ledger_sha_path.read_text(encoding="utf-8").strip().split()[0]
    actual_ledger_digest = sha256_file(ledger_path)
    if expected_ledger_digest != actual_ledger_digest:
        raise RuntimeError("VIOLATION [IX]: LEDGER.jsonl SHA-256 does not match LEDGER.sha256.")

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        entry = json.loads(raw)
        if entry.get("prev_chain_hash") != prev_chain_hash:
            raise RuntimeError(f"VIOLATION [IX]: Ledger chain broken at line {line_no}.")
        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{entry['batch_file']}:{entry['output_sha256']}:{entry['record_count']}".encode()
        )
        if entry.get("chain_hash") != expected_chain:
            raise RuntimeError(f"VIOLATION [IX]: Ledger tamper detected at line {line_no}.")
        prev_chain_hash = expected_chain
        for rhash in entry.get("record_hashes", []):
            seen_record_hashes.add(rhash)

    return prev_chain_hash, seen_record_hashes


def write_ledger_sha256(ledger_path: Path, ledger_sha_path: Path) -> None:
    """Commandment IX: Atomically refresh LEDGER.sha256 after appending to LEDGER.jsonl."""
    digest = sha256_file(ledger_path)
    tmp_path = ledger_sha_path.with_name(f".{ledger_sha_path.name}.tmp.{os.getpid()}")
    content = f"{digest}  {ledger_path.name}\n".encode("utf-8")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
    try:
        os.write(fd, content)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, ledger_sha_path)


def validate_record(record: dict, expected_tenant: str, rel_name: str, line_idx: int) -> None:
    """Enforce Commandments III, V, VIII, and X on each incoming record."""
    if not isinstance(record, dict):
        raise RuntimeError(f"VIOLATION [IX]: Non-object JSON record at {rel_name}:{line_idx}")

    # Commandment III: Strict source allowlist
    source = record.get("source")
    if source not in ALLOWED_SOURCES:
        raise RuntimeError(f"VIOLATION [III]: Disallowed source '{source}' at {rel_name}:{line_idx}")

    # Commandment V: Unbroken cryptographic lineage
    ts = record.get("ts")
    batch_id = record.get("batch_id")
    parent_sha = record.get("parent_sha256")
    if (
        not isinstance(ts, int)
        or isinstance(ts, bool)
        or ts <= 0
        or not isinstance(batch_id, str)
        or not batch_id.strip()
        or not isinstance(parent_sha, str)
        or not SHA256_HEX_RE.fullmatch(parent_sha)
    ):
        raise RuntimeError(f"VIOLATION [V]: Missing or invalid lineage fields at {rel_name}:{line_idx}")

    # Commandment VIII: Mandatory SPDX license compliance
    spdx = record.get("spdx_license")
    if not isinstance(spdx, str) or not SPDX_ID_RE.fullmatch(spdx):
        raise RuntimeError(f"VIOLATION [VIII]: Missing or invalid spdx_license at {rel_name}:{line_idx}")

    # Commandment X: Strict single-tenant boundary per batch
    tenant_id = record.get("tenant_id")
    if not isinstance(tenant_id, str) or not TENANT_ID_RE.fullmatch(tenant_id) or tenant_id != expected_tenant:
        raise RuntimeError(
            f"VIOLATION [X]: Cross-tenant or invalid tenant_id '{tenant_id}' at {rel_name}:{line_idx}"
        )


def ingest_batches(input_dir: Path, out_dir: Path, tenant_id: str) -> int:
    # Commandment X: Validate tenant identifier
    if not TENANT_ID_RE.fullmatch(tenant_id):
        print(f"VIOLATION [X]: Invalid tenant_id '{tenant_id}'.", file=sys.stderr)
        return 1

    # Commandment VII: Confirm zero network egress
    assert_no_way_out_egress()

    # Commandment II: Reject symlinked root directories before resolve()
    if input_dir.is_symlink() or out_dir.is_symlink():
        print("VIOLATION [II]: input_dir or out_dir cannot be a symlink.", file=sys.stderr)
        return 1

    # Commandment IV: Respect Sabbath / maintenance quiescence lock
    quiesce_lock = input_dir / ".SABBATH_QUIESCE"
    if quiesce_lock.is_symlink() or quiesce_lock.exists():
        print("HALTED [IV]: .SABBATH_QUIESCE active; ingestion paused for audit window.", file=sys.stderr)
        return 1

    # Commandment I: Single canonical manifest authority
    manifest = input_dir / "MANIFEST.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        print("VIOLATION [I]: Missing or invalid MANIFEST.sha256.", file=sys.stderr)
        return 1

    input_resolved = input_dir.resolve(strict=True)
    out_resolved = out_dir.resolve(strict=True)

    # Commandment VII: Ensure input and output directories are strictly isolated
    if (
        input_resolved == out_resolved
        or input_resolved.is_relative_to(out_resolved)
        or out_resolved.is_relative_to(input_resolved)
    ):
        print("VIOLATION [VII]: input_dir and out_dir must be strictly isolated.", file=sys.stderr)
        return 1

    # Commandment X: Isolate sealed output directory per tenant
    tenant_out_dir = out_resolved / tenant_id
    if tenant_out_dir.is_symlink():
        print(f"VIOLATION [II]: Tenant output path is a symlink: {tenant_out_dir}", file=sys.stderr)
        return 1
    tenant_out_dir.mkdir(mode=0o750, parents=False, exist_ok=True)

    ledger_path = tenant_out_dir / "LEDGER.jsonl"
    ledger_sha_path = tenant_out_dir / "LEDGER.sha256"
    prev_chain_hash, seen_record_hashes = verify_and_load_ledger(ledger_path, ledger_sha_path)

    manifest_lines = [
        ln.strip()
        for ln in manifest.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not manifest_lines:
        print("VIOLATION [I]: Empty MANIFEST.sha256.", file=sys.stderr)
        return 1

    for ln in manifest_lines:
        m = SHA256_LINE_RE.match(ln)
        if not m:
            print(f"VIOLATION [IX]: Malformed manifest entry: {ln}", file=sys.stderr)
            return 1

        expected_sha, rel_name = m.group(1), m.group(2)
        rel_path = Path(rel_name)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            print(f"VIOLATION [II]: Path traversal blocked: {rel_name}", file=sys.stderr)
            return 1

        # Commandment II: Check for symlinks BEFORE calling .resolve()
        assert_no_symlinks_in_tree(input_dir, rel_path)

        src_file = (input_dir / rel_path).resolve(strict=True)
        if not src_file.is_relative_to(input_resolved) or not src_file.is_file():
            print(f"VIOLATION [II]: Unverified source file: {rel_name}", file=sys.stderr)
            return 1

        # Commandment IX: Verify source digest prior to reading records
        actual_sha = sha256_file(src_file)
        if actual_sha != expected_sha:
            print(f"VIOLATION [IX]: SHA-256 mismatch on {rel_name}", file=sys.stderr)
            return 1

        # Commandment VI: Never overwrite existing output artifacts (WORM)
        safe_stem = rel_name.replace("/", "__")
        sealed_out_file = tenant_out_dir / f"{safe_stem}.sealed.jsonl"
        if sealed_out_file.is_symlink() or sealed_out_file.exists():
            print(f"VIOLATION [VI]: Output already exists (WORM forbids overwrite): {sealed_out_file.name}", file=sys.stderr)
            return 1

        accepted_lines: list[str] = []
        batch_record_hashes: list[str] = []

        for line_idx, raw_line in enumerate(src_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            validate_record(record, tenant_id, rel_name, line_idx)

            # Commandment IX: Deterministic canonical hash for deduplication
            canonical_payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rec_hash = sha256_bytes(canonical_payload)
            if rec_hash in seen_record_hashes:
                continue

            seen_record_hashes.add(rec_hash)
            batch_record_hashes.append(rec_hash)

            # Commandment V: Stamp immutable parent lineage
            enriched = {
                "record_sha256": rec_hash,
                "tenant_id": tenant_id,
                "parent_batch": rel_name,
                "parent_sha256": actual_sha,
                "ingested_utc": datetime.now(timezone.utc).isoformat(),
                "payload": record,
            }
            accepted_lines.append(json.dumps(enriched, sort_keys=True, separators=(",", ":")))

        # Commandment VI: Write sealed output atomically using O_CREAT | O_EXCL (0440 read-only)
        out_bytes = ("\n".join(accepted_lines) + ("\n" if accepted_lines else "")).encode("utf-8")
        fd = os.open(sealed_out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        try:
            os.write(fd, out_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        out_sha = sha256_bytes(out_bytes)
        chain_hash = sha256_bytes(
            f"{prev_chain_hash}:{sealed_out_file.name}:{out_sha}:{len(accepted_lines)}".encode()
        )
        ledger_entry = {
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "tenant_id": tenant_id,
            "batch_file": sealed_out_file.name,
            "input_file": rel_name,
            "input_sha256": actual_sha,
            "output_sha256": out_sha,
            "record_count": len(accepted_lines),
            "record_hashes": batch_record_hashes,
        }
        with ledger_path.open("a", encoding="utf-8") as lf:
            lf.write(json.dumps(ledger_entry, sort_keys=True, separators=(",", ":")) + "\n")
            lf.flush()
            os.fsync(lf.fileno())

        write_ledger_sha256(ledger_path, ledger_sha_path)
        prev_chain_hash = chain_hash

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic one-way diode ingestion engine (adpBetty).")
    parser.add_argument("--input-dir", type=Path, required=True, help="Ingress directory")
    parser.add_argument("--out-dir", type=Path, required=True, help="Sealed output root directory")
    parser.add_argument("--tenant-id", type=str, default="adpbetty-core", help="Strict tenant namespace")
    args = parser.parse_args()
    try:
        return ingest_batches(args.input_dir, args.out_dir, args.tenant_id)
    except Exception as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""Automated verification tests for DecaloguePlatformPolicy invariants (Commandments I–X)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ingest import ingest_batches


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_record(**overrides) -> dict:
    base = {
        "source": "global-news-feed",
        "ts": 1765742400,
        "batch_id": "batch-2026-12-14-001",
        "parent_sha256": "a" * 64,
        "spdx_license": "Apache-2.0",
        "tenant_id": "adpbetty-core",
        "headline": "Verified global telemetry event",
    }
    base.update(overrides)
    return base


def _stage_batch(inbox: Path, filename: str, records: list[dict]) -> str:
    payload = ("\n".join(json.dumps(r) for r in records) + "\n").encode("utf-8")
    target = inbox / filename
    target.write_bytes(payload)
    digest = _sha256(payload)
    (inbox / "MANIFEST.sha256").write_text(f"{digest}  {filename}\n", encoding="utf-8")
    return digest


def test_happy_path_seals_and_chains_ledger(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()

    rec1 = _valid_record(headline="Event A")
    rec2 = _valid_record(headline="Event B")
    # Duplicate of rec1 should be deterministically skipped (Commandment IX)
    _stage_batch(inbox, "feed_01.jsonl", [rec1, rec2, rec1])

    rc = ingest_batches(inbox, out, "adpbetty-core")
    assert rc == 0

    tenant_out = out / "adpbetty-core"
    sealed = tenant_out / "feed_01.jsonl.sealed.jsonl"
    ledger = tenant_out / "LEDGER.jsonl"
    ledger_sha = tenant_out / "LEDGER.sha256"

    assert sealed.is_file()
    assert (sealed.stat().st_mode & 0o777) == 0o440
    lines = sealed.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

    entry = json.loads(ledger.read_text(encoding="utf-8").splitlines()[0])
    assert entry["record_count"] == 2
    assert ledger_sha.read_text(encoding="utf-8").startswith(_sha256(ledger.read_bytes()))


def test_commandment_i_missing_manifest_fails_closed(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    assert ingest_batches(inbox, out, "adpbetty-core") == 1


def test_commandment_ii_symlink_rejected_before_resolve(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()

    real_file = inbox / "real.jsonl"
    payload = (json.dumps(_valid_record()) + "\n").encode("utf-8")
    real_file.write_bytes(payload)

    link_file = inbox / "alias.jsonl"
    link_file.symlink_to(real_file)
    (inbox / "MANIFEST.sha256").write_text(f"{_sha256(payload)}  alias.jsonl\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match=r"VIOLATION \[II\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_iii_disallowed_source_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "bad_src.jsonl", [_valid_record(source="untrusted-scraper")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[III\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_iv_sabbath_quiesce_halts_ingest(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "feed.jsonl", [_valid_record()])
    (inbox / ".SABBATH_QUIESCE").touch()

    assert ingest_batches(inbox, out, "adpbetty-core") == 1


def test_commandment_v_missing_lineage_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "orphan.jsonl", [_valid_record(parent_sha256="not-a-valid-sha256")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[V\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_vi_worm_forbids_overwrite(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "once.jsonl", [_valid_record()])

    assert ingest_batches(inbox, out, "adpbetty-core") == 0
    assert ingest_batches(inbox, out, "adpbetty-core") == 1


def test_commandment_viii_missing_spdx_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "unlicensed.jsonl", [_valid_record(spdx_license="")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[VIII\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_ix_tampered_batch_or_ledger_detected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "b1.jsonl", [_valid_record(headline="One")])
    assert ingest_batches(inbox, out, "adpbetty-core") == 0

    # Tamper with LEDGER.jsonl after sealing
    ledger = out / "adpbetty-core" / "LEDGER.jsonl"
    ledger.write_text(ledger.read_text(encoding="utf-8") + '{"tamper":true}\n', encoding="utf-8")

    _stage_batch(inbox, "b2.jsonl", [_valid_record(headline="Two")])
    with pytest.raises(RuntimeError, match=r"VIOLATION \[IX\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_x_cross_tenant_record_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "leak.jsonl", [_valid_record(tenant_id="other-tenant")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[X\]"):
        ingest_batches(inbox, out, "adpbetty-core")
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: adpbetty-no-way-out
  namespace: adpbetty-diode-core
spec:
  podSelector:
    matchLabels:
      app: adpbetty-diode-ingest
  policyTypes:
    - Ingress
    - Egress
  ingress: []
  egress: []
---
apiVersion: v1
kind: Pod
metadata:
  name: adpbetty-diode-ingest
  namespace: adpbetty-diode-core
  labels:
    app: adpbetty-diode-ingest
spec:
  runtimeClassName: gvisor
  restartPolicy: Never
  automountServiceAccountToken: false
  hostNetwork: false
  hostPID: false
  hostIPC: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    fsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: diode-engine
      image: ghcr.io/adpbetty/diode-ingest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      args:
        - "--input-dir=/data/inbox"
        - "--out-dir=/data/out"
        - "--tenant-id=adpbetty-core"
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
      resources:
        requests:
          cpu: "250m"
          memory: "256Mi"
        limits:
          cpu: "1000m"
          memory: "512Mi"
      volumeMounts:
        - name: inbox
          mountPath: /data/inbox
          readOnly: true
        - name: sealed-out
          mountPath: /data/out
          readOnly: false
  volumes:
    - name: inbox
      hostPath:
        path: /srv/adpbetty/inbox
        type: Directory
    - name: sealed-out
      hostPath:
        path: /srv/adpbetty/out
        type: Directory
[Unit]
Description=adpBetty One-Way-In No-Way-Out Decalogue Ingestion Engine
After=local-fs.target
ConditionPathExists=/srv/adpbetty/inbox/MANIFEST.sha256
ConditionPathExists=!/srv/adpbetty/inbox/.SABBATH_QUIESCE

[Service]
Type=oneshot
User=65534
Group=65534
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CPUQuota=100%
MemoryMax=512M
TasksMax=64
ReadOnlyPaths=/srv/adpbetty/inbox
ReadWritePaths=/srv/adpbetty/out
ExecStartPre=/usr/bin/sha256sum --strict --check /srv/adpbetty/inbox/MANIFEST.sha256
WorkingDirectory=/srv/adpbetty/inbox
ExecStart=/usr/bin/python3 /opt/adpbetty/ingest.py --input-dir /srv/adpbetty/inbox --out-dir /srv/adpbetty/out --tenant-id adpbetty-core

[Install]
WantedBy=multi-user.target

<img alt="phantom-camera-readme-header" width="1200px" src="https://phantom-camera.dev/assets/github/readme-header.svg">



<p align="center">
  <a href="https://godotengine.org/download/windows/">
      <img alt="Static Badge" src="https://img.shields.io/badge/Godot-4.4%2B-blue">
  </a>
  
  <a href="LICENSE">
    <img alt="GitHub License" src="https://img.shields.io/github/license/ramokz/phantom-camera">
  </a>
</p>

# What is it?
Phantom Camera is a Godot 4 plugin designed to provide and simplify common behaviors for the built-in `Camera2D` and `Camera3D` nodes - heavily inspired by a Unity package called Cinemachine.

It allows for simple behaviours such as following and looking at specific nodes, with an optional smooth/dampened movement, to more advance logic like reframing itself to keep multiple nodes in view and dynamically animate between specific camera positions, i.e. other `PhantomCamera` nodes, on demand.

https://github.com/ramokz/phantom-camera/assets/5159399/2a900def-4a8b-46c2-976c-b8e66feec953

<table>
  <tr>
    <th>Documentation & Guides</th>
    <th>Roadmap</th>
  <tr>
  <tbody>
  <tr>
    <td width="1200" align="center" valign="top">
      <a href="https://phantom-camera.dev/"><img src=".github/assets/icons/Readme-Wiki.svg"></a>
    </td>
     <td width="1200" align="center" valign="top">
      <a href="https://github.com/ramokz/phantom-camera/milestones"><img src=".github/assets/icons/Readme-Roadmap.svg"></a>
    </td>
  </tbody>
</table>

### Showcases

<table>
  <tr>
    <td>
      <a href="https://www.youtube.com/watch?v=1Gtvr-Jk-iE">
        <img src="https://phantom-camera.dev/assets/github/yt-gamefromscratch-0.png" width="100%" alt="GameFromScratch's Youtube Overview"/>
      </a>
    </td>
    <td>
      <a href="https://www.youtube.com/watch?v=85K0e2Y0U3Q">
        <img src="https://phantom-camera.dev/assets/github/yt-bissash-0.png" width="100%" alt="Bissash's Youtube Video"/>
      </a>
    </td>
</tr>
  <tr>
    <td align="center">
      <p>
        <i>(English)</i>
      </p>
      <p>
        <a href="https://www.youtube.com/watch?v=1Gtvr-Jk-iE" target="_blank">Phantom Camera For Godot Is Awesome!</a>
        <br>
        <b>GameFromScratch</b>
      </p>
    </td>
    <td align="center" valign="top">
      <p>
        <i>(Spanish)</i>
      </p>
      <p>
        <a href="https://www.youtube.com/watch?v=85K0e2Y0U3Q" target="_blank">Mejores cámaras con Phantom Camera</a>
        <br>
        <b>Bissash</b>
      </p>
    </td>
  </tr>
<tr>
    <td>
      <a href="https://www.youtube.com/watch?v=bKNmsae5zXk">
        <img src="https://phantom-camera.dev/assets/github/yt-devworm-0.png" width="100%" alt="Clécio Espindola GameDev's Youtube Video"/>
      </a>
    </td>
    <td>
      <a href="https://www.youtube.com/watch?v=PwM3Blvvwto?si=Xqt6uC36BlV9F5xr">
        <img src="https://phantom-camera.dev/assets/github/yt-gooselevram.webp" width="100%" alt="Gooselevram's Youtube Video"/>
      </a>
    </td>
</tr>
<tr>
  <td align="center">
    <p>
      <i>(English)</i>
    </p>
    <a href="https://youtube.com/watch?v=bKNmsae5zXk" target="_blank">
      The 4 MUST Have ADDONS for Godot 4
    </a>
      <br>
      <b>DevWorm</b>
  </td>
  <td align="center">
    <p>
      <i>(English)</i>
    </p>
    <p>
      <a href="https://www.youtube.com/watch?v=PwM3Blvvwto?si=Xqt6uC36BlV9F5xr" target="_blank">
         Implementing a 2d Multi-Camera System in my indie game | Devlog
      </a>
      <br>
      <b>Gooselevram</b>
    </p>
  </td>
</tr>
</table>

# Features

<a href="https://phantom-camera.dev/priority">
<img src="https://phantom-camera.dev/assets/icons/feature-priority.svg" width="100"/>
</a>
<h3>
    <a href="https://phantom-camera.dev/priority">Priority</a>
</h3>
<p>
Determines which <code>PhantomCamera</code> should be active with the <code>Camera2D</code>/<code>Camera3D</code>.
</p>
<p>
When a new camera recieves a higher priority than currently active <code>PhantomCamera</code> the <code>Camera2D</code>/<code>Camera3D</code> will seamlessly transition to the new one.
</p>

<hr>

<a href="https://phantom-camera.dev/follow-modes/overview">
<img src="https://phantom-camera.dev/assets/icons/feature-follow.svg" width="100"/>
</a>
<h3>
<a href="https://phantom-camera.dev/follow-modes/overview">Follow Mode</a>
</h3>
<p>
Define how the <code>Camera2D</code>/<code>Camera3D</code> should follow, or reposition based on, its target(s).
</p>

<a href="https://phantom-camera.dev/follow-modes/glued">
  <img src="https://phantom-camera.dev/assets/icons/follow-glued.svg"/>
</a>
<h4>
  <a href="https://phantom-camera.dev/follow-modes/glued">Glued</a>
</h4>
<p>
  Sticks to its target.
</p>

<br>

<a href="https://phantom-camera.dev/follow-modes/simple">
  <img src="https://phantom-camera.dev/assets/icons/follow-simple.svg"/>
</a>
<h4>
    <a href="https://phantom-camera.dev/follow-modes/simple">Simple</a>
</h4>
<p>
  Follows the target with an optional offset and damping.
</p>

<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">      
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/ec211454-5079-44d7-b4f9-29204f3f836f"/> 
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/b992b06f-e9bb-4f52-b55d-427c10fbef72"/>
        </td>
    </tr>
</table>

<br>

<a href="https://phantom-camera.dev/follow-modes/group">
  <img src="https://phantom-camera.dev/assets/icons/follow-group.svg"/>
</a>

<h4><a href="https://phantom-camera.dev/follow-modes/group">Group</a></h4>
<p>
  Follows the centre of a collection of targets.
</p>
<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/e1905dd4-16cf-43ab-a369-5ac29e820a38"/>
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/60732a36-ff63-461d-972b-be179121fd12"/>
        </td>
    </tr>
</table>


<br>

<a href="https://phantom-camera.dev/follow-modes/path">
  <img src="https://phantom-camera.dev/assets/icons/follow-path.svg"/>
</a>
<h4>
    <a href="https://phantom-camera.dev/follow-modes/path">Path</a>
</h4>
<p>
  Follows a target while being positionally confined to a <code>Path node</code>.
</p>
<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/2b099a97-ef6d-4546-8863-a03297eef830"/>
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/521f713a-eee4-488e-9093-17aaa3c31acb"/>
        </td>
    </tr>
</table>

<br>

<a href="https://phantom-camera.dev/follow-modes/framed">
  <img src="https://phantom-camera.dev/assets/icons/follow-framed.svg"/>
</a>
<h4>
    <a href="https://phantom-camera.dev/follow-modes/framed">Framed</a>
</h4>
<p>
  Enables dynamic framing of a given target using dead zones. Dead zones enable the camera to remain still until the target moves far enough away from the camera's view. This is determined by the horizontal and vertical dead zone size in their respective properties within the inspector.
</p>
<table>
    <thead>
        <tr>
            <th align="center" valign="top">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">      
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/a887a603-b95f-474e-9141-b451ac6a8d91"/> 
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/ff091b27-bdbb-4115-a3f2-939a24b2b6de"/>
        </td>
    </tr>
</table>

<br>

<a href="https://phantom-camera.dev/follow-modes/third-person">
  <img src="https://phantom-camera.dev/assets/icons/follow-third-person.svg"/>
</a>
<h4>
    <a href="https://phantom-camera.dev/follow-modes/third-person">Third Person</a>
</h4>
<p>
  As the name implies, this mode is meant to be used for third person camera experiences.<br>
It works by applying a <code>SpringArm3D</code> node as a parent, where its properties, such as <code>Collison Mask</code>, <code>Spring Length</code> and <code>Margin</code>, can be adjusted from the <code>PhantomCamera</code> node.
</p>
<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">      
            Not available in 2D
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/419c403d-257a-4d15-8c16-04972fc36a43"/>
        </td>
    </tr>
</table>

<hr>

<a href="https://phantom-camera.dev/core-nodes/phantom-camera-2d#zoom">
<img src="https://phantom-camera.dev/assets/icons/feature-zoom.svg" width="100"/>
</a>
<h3>
<a href="https://phantom-camera.dev/core-nodes/phantom-camera-2d#zoom">Zoom (2D)</a>
</h3>
<p>
Define the Zoom level for the <code>Camera2D</code>.
</p>

<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/327db36a-29c1-40d3-a378-18e98d9012ce"/>
        </td>
        <td align="center" valign="center">
            Not available in 3D
        </td>
    </tr>
</table>

<hr>

<a href="https://phantom-camera.dev/look-at-modes/overview">
<img src="https://phantom-camera.dev/assets/icons/feature-look-at.svg" width="100"/>
</a>

<h3>
<a href="https://phantom-camera.dev/look-at-modes/overview">Look At (3D)</a>
</h3>
<p>
Defines where the <code>Camera3D</code> should be looking—adjusting its rotational value.
</p>
<a href="https://phantom-camera.dev/look-at-modes/mimic">
<img src="https://phantom-camera.dev/assets/icons/look-at-mimic.svg"/>
</a>
<br>
<h4>
  <a href="https://phantom-camera.dev/look-at-modes/mimic">Mimic</a>
</h4>
<p>
Copies the rotational value of its target.
</p>

<br>

<a href="https://phantom-camera.dev/look-at-modes/simple">
<img src="https://phantom-camera.dev/assets/icons/look-at-simple.svg"/>
</a>
<br>
<h4>
  <a href="https://phantom-camera.dev/look-at-modes/simple">Simple</a>
</h4>
<p>
Looks At the target with an optional offset.
</p>

<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">      
            Not available in 2D
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/9f740b3d-a244-4ada-88da-e7160cb7b0b0"/>
        </td>
    </tr>
</table>

<br>

<a href="https://phantom-camera.dev/look-at-modes/group">
 <img src="https://phantom-camera.dev/assets/icons/look-at-group.svg"/>
  <h4> 
   <a href="https://phantom-camera.dev/look-at-modes/group">Group</a>
  </h4>
</a>
<p>
 Looks at the centre of a collection of targets.
</p>

<table>
    <thead>
        <tr>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top" width="2000">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">      
            Not available in 2D
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/5350d466-a1ca-48b6-8b4f-bfc4009e2f6f"/>
        </td>
    </tr>
</table>

<hr>

<a href="https://phantom-camera.dev/tween">
<img src="https://phantom-camera.dev/assets/icons/feature-tween.svg" width="100"/>
</a>
<h3>
<a href="https://phantom-camera.dev/tween">Tween</a>
</h3>
<p>
Tweak how the <code>Camera2d</code>/<code>Camera3D</code> tweens to a newly active <code>PhantomCamera</code>.
</p>

<table>
    <thead>
        <tr>
            <th align="center" valign="top">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-2D.svg" width="32" height="32"/>
              <br/>
              <b>2D</b>
            </th>
            <th align="center" valign="top">
              <img src="https://phantom-camera.dev/assets/icons/phantom-camera-3D.svg" width="32" height="32"/>
              <br/>
              <b>3D</b>
            </th>
        </tr>
    </thead>
    <tr>
        <td align="center">      
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/b11e9447-26fe-4cda-b0af-8f0d2507bcdf"/> 
        </td>
        <td align="center">
            <video src="https://github.com/ramokz/phantom-camera/assets/5159399/ec551b24-228e-4617-88e4-728315cf163d"/>
        </td>
    </tr>
</table>

<hr>

<a href="https://phantom-camera.dev/viewfinder">
    <img src="https://phantom-camera.dev/assets/icons/feature-viewfinder.svg" width="100" />
</a>

<h3><a href="https://phantom-camera.dev/viewfinder">Viewfinder</a></h3>

https://github.com/ramokz/phantom-camera/assets/5159399/6c9d1653-b4c6-4b5d-8855-402776645689

Preview what the `Camera2D` / `Camera3D` sees when attached to a PhantomCamera. Accessible from the bottom panel labelled `Phantom Camera`. The viewfinder rendering of the scene will only work when the combination of a `Camera`, `PhantomCameraHost` and `PhantomCamera` are present in the scene.

<hr>

### 🪀 Example Scenes
A 2D and 3D example scenes can be found inside `res://addons/phantom_camera/examples`.

## 💾 Installation
### Asset Library (Recommended - Stable)
1. In Godot, open the `AssetLib` tab.
2. Search for and select "Phantom Camera".
3. Download then install the plugin (be sure to only select the `phantom_camera` directory).
4. Enable the plugin inside `Project/Project Settings/Plugins`.

### Github Releases (Recommended - Stable)
1. Download a [release build](https://github.com/ramokz/phantom-camera/releases/).
2. Extract the zip file and move the `addons/phantom_camera` directory into the project root location.
3. Enable the plugin inside `Project/Project Settings/Plugins`.

### Github Main (Latest - Unstable)
1. Download the latest [`main branch`](https://github.com/ramokz/phantom-camera/archive/refs/heads/main.zip).
2. Extract the zip file and move the `addons/phantom_camera` directory into project's root location.
3. Enable the plugin inside `Project/Project Settings/Plugins`.

For more help,
see [Godot's official documentation](https://docs.godotengine.org/en/stable/tutorials/plugins/editor/installing_plugins.html)

## 📖 Roadmap
See the [project page](https://github.com/users/ramokz/projects/3/views/8) for upcoming features.

## FAQ
See the [FAQ page on the documentation site](https://phantom-camera.dev/support/faq).

## Contribution
See the [contribution guidelines on the documentation site](https://phantom-camera.dev/support/how-to-contribute).

## AI / LLM Policy
The use of AI / LLM in any shape or form is **not** permitted.

## Credits
- [Unity's Cinemachine Package](https://unity.com/unity/features/editor/art-and-design/cinemachine) for the key
  inspiration
- [Godot](https://godotengine.org/) for their amazing work creating the engine
- And all [the project's contributors](https://github.com/ramokz/phantom-camera/graphs/contributors)

[MIT License](https://github.com/ramokz/phantom-camera/blob/main/LICENSE)
