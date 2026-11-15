#!/usr/bin/env python3
"""
File Integrity Checker (SHA-256)
================================

A small File Integrity Monitoring (FIM) CLI.

  init   -> scan a file/directory and write a JSON baseline manifest
            (optionally signed with HMAC-SHA256)
  verify -> compare the current filesystem state against a baseline and
            report Verified / Modified / Added / Deleted / Unreadable files

Exit codes
  0  everything verified, no drift
  1  drift detected (modified / added / deleted / unreadable files)
  2  operational or security error (bad/forged baseline, bad arguments, I/O)
"""

from __future__ import annotations

import argparse
import fnmatch
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    TaskProgressColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)
from rich.table import Table
from rich.text import Text

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

VERSION = "1.0.0"
MANIFEST_VERSION = 1
CHUNK_SIZE = 64 * 1024  # 64 KiB read buffer -> constant memory use
DEFAULT_BASELINE = "fim_baseline.json"
DEFAULT_EXCLUDES = [".git", "__pycache__", ".venv", "*.tmp"]

# PBKDF2-HMAC-SHA256 work factor for deriving the signing key from the passphrase.
PBKDF2_ITERATIONS = 600_000
PBKDF2_MIN_ITERATIONS = 100_000        # reject downgraded baselines
PBKDF2_MAX_ITERATIONS = 10_000_000     # reject DoS-sized values in untrusted JSON
SALT_BYTES = 16

EXIT_OK, EXIT_DRIFT, EXIT_ERROR = 0, 1, 2

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

console = Console()
err_console = Console(stderr=True)


class ManifestError(Exception):
    """Baseline file is missing, malformed, or fails authentication."""


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #

def hash_file(
    path: Path, on_chunk: Optional[Callable[[int], None]] = None
) -> tuple[str, int, int]:
    """Return (sha256_hex, bytes_hashed, mtime_ns) using chunked reads."""
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
            if on_chunk:
                on_chunk(len(chunk))
        mtime_ns = os.fstat(fh.fileno()).st_mtime_ns
    return digest.hexdigest(), total, mtime_ns


def hashes_equal(a: str, b: str) -> bool:
    """Constant-time comparison of two hex digests."""
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


# --------------------------------------------------------------------------- #
# Filesystem scanning
# --------------------------------------------------------------------------- #

@dataclass
class FileRef:
    abs_path: Path
    rel: str   # POSIX-style path relative to scan root
    size: int


def is_excluded(rel_posix: str, name: str, patterns: list[str]) -> bool:
    """Match a pattern against the entry name or its relative POSIX path.

    fnmatchcase keeps behaviour identical across operating systems.
    """
    for pat in patterns:
        pat = pat.rstrip("/")
        if fnmatch.fnmatchcase(name, pat) or fnmatch.fnmatchcase(rel_posix, pat):
            return True
    return False


def scan_tree(
    target: Path, excludes: list[str], skip_abs: set[Path]
) -> tuple[list[FileRef], list[tuple[str, str]]]:
    """Enumerate regular files under `target` (a file or directory).

    Symlinks are never followed. Unreadable directories, broken symlinks and
    non-regular files are recorded in `skipped` instead of aborting the scan.
    Returns (files, skipped[(rel_path, reason)]).
    """
    files: list[FileRef] = []
    skipped: list[tuple[str, str]] = []

    if target.is_file():
        try:
            st = target.stat()
            files.append(FileRef(target, target.name, st.st_size))
        except OSError as exc:
            skipped.append((target.name, f"{type(exc).__name__}: {exc.strerror or exc}"))
        return files, skipped

    def rel_of(p: str | Path) -> str:
        try:
            return Path(p).relative_to(target).as_posix()
        except ValueError:
            return Path(p).as_posix()

    def on_walk_error(exc: OSError) -> None:
        skipped.append(
            (rel_of(exc.filename or ""), f"{type(exc).__name__}: {exc.strerror or exc}")
        )

    for dirpath, dirnames, filenames in os.walk(
        target, topdown=True, followlinks=False, onerror=on_walk_error
    ):
        dp = Path(dirpath)

        keep: list[str] = []
        for d in sorted(dirnames):
            rel = (dp / d).relative_to(target).as_posix()
            if is_excluded(rel, d, excludes):
                continue
            if (dp / d).is_symlink():
                skipped.append((rel, "symlink (not followed)"))
                continue
            keep.append(d)
        dirnames[:] = keep  # prune in place

        for name in sorted(filenames):
            p = dp / name
            rel = p.relative_to(target).as_posix()
            if is_excluded(rel, name, excludes) or p in skip_abs:
                continue
            try:
                st = p.lstat()
            except OSError as exc:
                skipped.append((rel, f"{type(exc).__name__}: {exc.strerror or exc}"))
                continue
            if stat.S_ISLNK(st.st_mode):
                reason = "symlink (not followed)"
                if not p.exists():
                    reason = "broken symlink"
                skipped.append((rel, reason))
            elif not stat.S_ISREG(st.st_mode):
                skipped.append((rel, "not a regular file"))
            else:
                files.append(FileRef(p, rel, st.st_size))

    return files, skipped


@dataclass
class HashResult:
    sha256: Optional[str] = None
    size: int = 0
    mtime_ns: int = 0
    error: Optional[str] = None


def hash_all(refs: list[FileRef], label: str) -> dict[str, HashResult]:
    """Hash every file with a byte-based Rich progress bar."""
    results: dict[str, HashResult] = {}
    total_bytes = max(sum(r.size for r in refs), 1)

    progress = Progress(
        TextColumn("[bold cyan]{task.fields[label]}"),
        BarColumn(),
        TaskProgressColumn(),
        TransferSpeedColumn(),
        TimeRemainingColumn(),
        TextColumn("[dim]{task.fields[current]}", justify="left"),
        console=err_console,
        transient=True,
    )
    with progress:
        task = progress.add_task("hash", total=total_bytes, label=label, current="")
        for ref in refs:
            shown = ref.rel if len(ref.rel) <= 40 else "…" + ref.rel[-39:]
            progress.update(task, current=shown)
            try:
                sha, size, mtime_ns = hash_file(
                    ref.abs_path, lambda n: progress.update(task, advance=n)
                )
                results[ref.rel] = HashResult(sha, size, mtime_ns)
            except PermissionError as exc:
                results[ref.rel] = HashResult(error=f"PermissionError: {exc.strerror or exc}")
            except OSError as exc:  # locked files, vanished mid-scan, I/O errors
                results[ref.rel] = HashResult(error=f"{type(exc).__name__}: {exc.strerror or exc}")
        progress.update(task, completed=total_bytes, current="")
    return results


# --------------------------------------------------------------------------- #
# Manifest, HMAC signing and I/O
# --------------------------------------------------------------------------- #

def canonical_bytes(manifest: dict) -> bytes:
    """Deterministic serialisation of the manifest (minus its signature)."""
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)


def sign_manifest(manifest: dict, passphrase: str) -> None:
    salt = secrets.token_bytes(SALT_BYTES)
    key = derive_key(passphrase, salt, PBKDF2_ITERATIONS)
    mac = hmac.new(key, canonical_bytes(manifest), hashlib.sha256).hexdigest()
    manifest["signature"] = {
        "algorithm": "HMAC-SHA256",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": salt.hex(),
        "mac": mac,
    }


def verify_signature(manifest: dict, passphrase: str) -> bool:
    sig = manifest.get("signature")
    if not isinstance(sig, dict):
        raise ManifestError("Baseline has no signature block.")
    try:
        if sig.get("algorithm") != "HMAC-SHA256" or sig.get("kdf") != "PBKDF2-HMAC-SHA256":
            raise ManifestError("Unsupported signature algorithm.")
        iterations = sig["iterations"]
        if not isinstance(iterations, int) or not (
            PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS
        ):
            raise ManifestError("KDF iteration count outside accepted range.")
        salt = bytes.fromhex(sig["salt"])
        stored_mac = str(sig["mac"]).lower()
    except (KeyError, ValueError, TypeError) as exc:
        raise ManifestError(f"Malformed signature block: {exc}") from exc

    key = derive_key(passphrase, salt, iterations)
    expected = hmac.new(key, canonical_bytes(manifest), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), stored_mac.encode("ascii", "replace"))


def load_manifest(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise ManifestError(f"Baseline not found: {path}") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Cannot read baseline {path}: {exc}") from exc

    if not isinstance(data, dict) or data.get("version") != MANIFEST_VERSION:
        raise ManifestError("Unsupported or malformed baseline (bad version).")
    if data.get("target_type") not in ("file", "directory"):
        raise ManifestError("Baseline has invalid 'target_type'.")
    if not isinstance(data.get("excludes"), list) or not all(
        isinstance(e, str) for e in data["excludes"]
    ):
        raise ManifestError("Baseline has invalid 'excludes'.")
    files = data.get("files")
    if not isinstance(files, dict):
        raise ManifestError("Baseline has invalid 'files' section.")
    for rel, meta in files.items():
        if (
            not isinstance(meta, dict)
            or not isinstance(meta.get("sha256"), str)
            or not SHA256_RE.match(meta["sha256"])
            or not isinstance(meta.get("size"), int)
        ):
            raise ManifestError(f"Malformed baseline entry: {rel!r}")
    return data


def write_manifest_atomic(manifest: dict, path: Path) -> None:
    """Write via temp file + os.replace so a crash never leaves a half-written baseline."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".fim_", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True, ensure_ascii=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass  # best-effort (e.g. Windows)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------- #
# Presentation helpers
# --------------------------------------------------------------------------- #

def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def iso_from_ns(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc).isoformat(timespec="seconds")


def prompt_passphrase(confirm: bool) -> str:
    pw = getpass.getpass("Baseline passphrase: ")
    if not pw:
        raise ManifestError("Passphrase must not be empty.")
    if confirm and getpass.getpass("Confirm passphrase: ") != pw:
        raise ManifestError("Passphrases do not match.")
    return pw


def print_skipped(skipped: list[tuple[str, str]]) -> None:
    if not skipped:
        return
    table = Table(title="Skipped entries", title_style="bold yellow", header_style="bold")
    table.add_column("Path", overflow="fold")
    table.add_column("Reason", style="yellow")
    for rel, reason in sorted(skipped):
        table.add_row(Text(rel), reason)
    console.print(table)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser()
    if not target.exists():
        err_console.print(f"[bold red]Error:[/] target does not exist: {Text(str(target))}")
        return EXIT_ERROR
    target = target.resolve()
    baseline_path = Path(args.output).expanduser().resolve()

    if baseline_path.exists() and not args.force:
        err_console.print(
            f"[bold red]Error:[/] {Text(str(baseline_path))} already exists. "
            "Use --force to overwrite."
        )
        return EXIT_ERROR

    excludes = ([] if args.no_default_excludes else list(DEFAULT_EXCLUDES)) + (args.exclude or [])

    passphrase = prompt_passphrase(confirm=True) if args.sign else None

    started = time.monotonic()
    refs, skipped = scan_tree(target, excludes, {baseline_path})
    if not refs:
        err_console.print("[bold red]Error:[/] no files found to baseline.")
        print_skipped(skipped)
        return EXIT_ERROR

    results = hash_all(refs, "Baselining")

    files: dict[str, dict] = {}
    for rel, res in results.items():
        if res.error:
            skipped.append((rel, res.error))
            continue
        files[rel] = {
            "sha256": res.sha256,
            "size": res.size,
            "mtime_ns": res.mtime_ns,
            "mtime_utc": iso_from_ns(res.mtime_ns),
        }

    if not files:
        err_console.print("[bold red]Error:[/] every file was unreadable; no baseline written.")
        print_skipped(skipped)
        return EXIT_ERROR

    manifest = {
        "version": MANIFEST_VERSION,
        "tool": f"fim-sha256/{VERSION}",
        "algorithm": "SHA-256",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target_name": target.name,
        "target_type": "file" if target.is_file() else "directory",
        "excludes": excludes,
        "files": dict(sorted(files.items())),
    }
    if passphrase is not None:
        sign_manifest(manifest, passphrase)

    try:
        write_manifest_atomic(manifest, baseline_path)
    except OSError as exc:
        err_console.print(f"[bold red]Error:[/] cannot write baseline: {exc}")
        return EXIT_ERROR

    total = sum(f["size"] for f in files.values())
    body = Text()
    body.append("Target:     ", style="bold"); body.append(f"{target}\n")
    body.append("Baseline:   ", style="bold"); body.append(f"{baseline_path}\n")
    body.append("Files:      ", style="bold"); body.append(f"{len(files)} ({human_size(total)})\n")
    body.append("Excludes:   ", style="bold"); body.append(f"{', '.join(excludes) or '(none)'}\n")
    body.append("Skipped:    ", style="bold"); body.append(f"{len(skipped)}\n")
    body.append("Signature:  ", style="bold")
    if passphrase is not None:
        body.append("HMAC-SHA256 (signed)\n", style="green")
    else:
        body.append("none — baseline can be silently replaced (use --sign)\n", style="yellow")
    body.append("Duration:   ", style="bold"); body.append(f"{time.monotonic() - started:.2f}s")
    console.print(Panel(body, title="[bold green]Baseline created", border_style="green"))
    print_skipped(skipped)
    return EXIT_OK


STATUS_STYLE = {
    "VERIFIED": "green",
    "MODIFIED": "bold red",
    "ADDED": "yellow",
    "DELETED": "bold magenta",
    "UNREADABLE": "dark_orange",
}


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser()
    if not target.exists():
        err_console.print(f"[bold red]Error:[/] target does not exist: {Text(str(target))}")
        return EXIT_ERROR
    target = target.resolve()
    baseline_path = Path(args.baseline).expanduser().resolve()

    try:
        manifest = load_manifest(baseline_path)
    except ManifestError as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        return EXIT_ERROR

    # ---- baseline authentication ------------------------------------------
    signed = "signature" in manifest
    sig_label = Text("not signed", style="yellow")
    if signed:
        try:
            ok = verify_signature(manifest, prompt_passphrase(confirm=False))
        except ManifestError as exc:
            err_console.print(f"[bold red]Error:[/] {exc}")
            return EXIT_ERROR
        if not ok:
            err_console.print(
                Panel(
                    "HMAC verification FAILED.\nEither the passphrase is wrong or the baseline "
                    "file has been modified. Results cannot be trusted; aborting.",
                    title="[bold red]BASELINE AUTHENTICATION FAILED",
                    border_style="red",
                )
            )
            return EXIT_ERROR
        sig_label = Text("valid (HMAC-SHA256)", style="green")
    elif args.require_signed:
        err_console.print(
            "[bold red]Error:[/] --require-signed set but the baseline carries no signature. "
            "It may have been replaced or stripped."
        )
        return EXIT_ERROR

    # ---- target / baseline type consistency -------------------------------
    is_file_target = target.is_file()
    if (manifest["target_type"] == "file") != is_file_target:
        err_console.print(
            f"[bold red]Error:[/] baseline was created for a {manifest['target_type']}, "
            f"but target is a {'file' if is_file_target else 'directory'}."
        )
        return EXIT_ERROR

    # Exclusions come from the (authenticated) baseline, never from the CLI,
    # so they cannot be abused to hide changes at verification time.
    excludes: list[str] = manifest["excludes"]
    baseline_files: dict[str, dict] = manifest["files"]

    started = time.monotonic()
    refs, skipped = scan_tree(target, excludes, {baseline_path})
    results = hash_all(refs, "Verifying")

    skipped_map = dict(skipped)
    rows: list[tuple[str, str, str]] = []  # (status, path, detail)

    for rel in sorted(baseline_files):
        base = baseline_files[rel]
        cur = results.get(rel)
        if cur is None:
            if rel in skipped_map:
                rows.append(("UNREADABLE", rel, skipped_map[rel]))
                continue
            parent_block = next(
                (r for r, why in skipped if rel.startswith(r.rstrip("/") + "/")), None
            )
            if parent_block is not None:
                rows.append(("UNREADABLE", rel, f"inside inaccessible path: {skipped_map[parent_block]}"))
            else:
                rows.append(("DELETED", rel, "file no longer present"))
        elif cur.error:
            rows.append(("UNREADABLE", rel, cur.error))
        elif hashes_equal(cur.sha256 or "", base["sha256"]):
            rows.append(("VERIFIED", rel, ""))
        else:
            rows.append((
                "MODIFIED",
                rel,
                f"sha256 {base['sha256'][:12]}… → {(cur.sha256 or '')[:12]}…  "
                f"size {human_size(base['size'])} → {human_size(cur.size)}",
            ))

    if not is_file_target:
        for rel in sorted(set(results) - set(baseline_files)):
            cur = results[rel]
            detail = cur.error or f"sha256 {(cur.sha256 or '')[:12]}…  size {human_size(cur.size)}"
            rows.append(("ADDED", rel, detail))

    counts = {k: 0 for k in STATUS_STYLE}
    for status, _, _ in rows:
        counts[status] += 1

    table = Table(title="Integrity Report", header_style="bold", show_lines=False)
    table.add_column("Status", no_wrap=True)
    table.add_column("Path", overflow="fold")
    table.add_column("Details", overflow="fold", style="dim")
    order = {k: i for i, k in enumerate(["MODIFIED", "DELETED", "ADDED", "UNREADABLE", "VERIFIED"])}
    shown = 0
    for status, rel, detail in sorted(rows, key=lambda r: (order[r[0]], r[1])):
        if status == "VERIFIED" and not args.show_unchanged:
            continue
        table.add_row(Text(status, style=STATUS_STYLE[status]), Text(rel), detail)
        shown += 1
    if shown:
        console.print(table)

    drift = sum(counts[k] for k in ("MODIFIED", "ADDED", "DELETED", "UNREADABLE"))
    body = Text()
    body.append("Target:      ", style="bold"); body.append(f"{target}\n")
    body.append("Baseline:    ", style="bold"); body.append(f"{baseline_path} ({manifest.get('created_utc', '?')})\n")
    body.append("Signature:   ", style="bold"); body.append_text(sig_label); body.append("\n")
    for status in ("VERIFIED", "MODIFIED", "ADDED", "DELETED", "UNREADABLE"):
        body.append(f"{status.title():<12} ", style="bold")
        body.append(f"{counts[status]}\n", style=STATUS_STYLE[status] if counts[status] else "")
    body.append("Duration:    ", style="bold"); body.append(f"{time.monotonic() - started:.2f}s")
    if not signed:
        body.append("\n\nWarning: unsigned baseline. An attacker with write access could have "
                    "replaced it. Use `init --sign` and `verify --require-signed`.", style="yellow")

    if drift:
        console.print(Panel(body, title="[bold red]INTEGRITY DRIFT DETECTED", border_style="red"))
    else:
        console.print(Panel(body, title="[bold green]ALL FILES VERIFIED", border_style="green"))
    print_skipped([s for s in skipped if s[0] not in baseline_files])
    return EXIT_DRIFT if drift else EXIT_OK


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fim",
        description="File Integrity Checker (SHA-256) with optional HMAC-signed baselines.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create a baseline manifest for a file or directory")
    p_init.add_argument("target", help="file or directory to baseline")
    p_init.add_argument("-o", "--output", default=DEFAULT_BASELINE, help=f"baseline path (default: {DEFAULT_BASELINE})")
    p_init.add_argument("-e", "--exclude", action="append", metavar="PATTERN",
                        help="glob pattern to ignore (repeatable), e.g. -e '*.log' -e build")
    p_init.add_argument("--no-default-excludes", action="store_true",
                        help=f"do not apply default excludes ({', '.join(DEFAULT_EXCLUDES)})")
    p_init.add_argument("--sign", action="store_true", help="sign baseline with HMAC-SHA256 (prompts for passphrase)")
    p_init.add_argument("--force", action="store_true", help="overwrite an existing baseline")
    p_init.set_defaults(func=cmd_init)

    p_ver = sub.add_parser("verify", help="compare the current state against a baseline")
    p_ver.add_argument("target", help="file or directory to verify")
    p_ver.add_argument("-b", "--baseline", default=DEFAULT_BASELINE, help=f"baseline path (default: {DEFAULT_BASELINE})")
    p_ver.add_argument("--require-signed", action="store_true",
                       help="fail if the baseline is not HMAC-signed (defeats signature-stripping)")
    p_ver.add_argument("--show-unchanged", action="store_true", help="also list verified files")
    p_ver.set_defaults(func=cmd_verify)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ManifestError as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        err_console.print("\n[yellow]Interrupted.[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
