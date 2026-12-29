#!/usr/bin/env python3
"""Read-only duplicate inventory for a Linux directory tree."""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import stat
import sys
from dataclasses import dataclass
from typing import Sequence

VERSION = "0.1.1"
CHUNK_SIZE = 1024 * 1024


class ChangedDuringScan(Exception):
    """A filesystem entry no longer matches the observation."""


@dataclass(frozen=True)
class Member:
    path: str
    device: int
    inode: int
    directory_ids: tuple[tuple[int, int], ...]
    observed_signature: tuple[int, ...]


def identity(st: os.stat_result) -> tuple[int, int]:
    return (st.st_dev, st.st_ino)


def signature(st: os.stat_result) -> tuple[int, ...]:
    # Ignore atime: a read may legitimately update it.
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)


def supported() -> bool:
    """Fail closed rather than silently use weaker pathname operations."""
    return (
        sys.platform.startswith("linux")
        and all(hasattr(os, name) for name in ("O_PATH", "O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"))
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.listdir in os.supports_fd
        and os.path.isdir("/proc/self/fd")
    )


def dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def open_root(path: str) -> tuple[int, str]:
    if not path:
        raise ValueError("directory must not be empty; use . to scan the working directory")
    # Do not canonicalize symlinks or use resolve(); reject ambiguous parent paths.
    if ".." in path.split(os.sep):
        raise ValueError("parent components ('..') are not accepted")
    absolute = os.path.abspath(path)
    fd = os.open(os.sep, dir_flags())
    try:
        for component in absolute.split(os.sep):
            if not component:
                continue
            new_fd = os.open(component, dir_flags(), dir_fd=fd)
            os.close(fd)
            fd = new_fd
        return fd, absolute
    except BaseException:
        os.close(fd)
        raise


def reopen_directory(root: int, parts: tuple[str, ...],
                     expected: tuple[tuple[int, int], ...]) -> int:
    """Verify each previously observed directory as we reopen it."""
    fd = os.dup(root)
    try:
        for part, observed in zip(parts, expected, strict=True):
            new_fd = os.open(part, dir_flags(), dir_fd=fd)
            os.close(fd)
            fd = new_fd
            if identity(os.fstat(fd)) != observed:
                raise ChangedDuringScan("directory replaced")
        return fd
    except BaseException:
        os.close(fd)
        raise


def hash_regular(parent: int, name: str, seen: os.stat_result) -> str:
    """Pin and check a regular inode before opening it for reading.

    O_PATH prevents opening device nodes or FIFOs if the entry was replaced
    between stat and open. /proc/self/fd/<n> reopens only our pinned descriptor.
    """
    anchor = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        before = os.fstat(anchor)
        if not stat.S_ISREG(before.st_mode) or signature(before) != signature(seen):
            raise ChangedDuringScan("file replaced or changed before reading")
        fd = os.open(f"/proc/self/fd/{anchor}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if signature(os.fstat(fd)) != signature(before):
                raise ChangedDuringScan("file changed before hashing")
            h = hashlib.sha256()
            remaining = before.st_size
            # Bound reads to the original size; growth is detected by fstat.
            while remaining:
                data = os.read(fd, min(CHUNK_SIZE, remaining))
                if not data:
                    raise ChangedDuringScan("file shrank while reading")
                remaining -= len(data)
                h.update(data)
            if signature(os.fstat(fd)) != signature(before):
                raise ChangedDuringScan("file changed while reading")
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if signature(current) != signature(before):
                raise ChangedDuringScan("path replaced or changed after reading")
            return h.hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(anchor)


def revalidate_member(root: int, member: Member) -> None:
    """Check the observed regular entry's metadata through its original parents."""
    *parts, name = member.path.split("/")
    parent = reopen_directory(root, tuple(parts), member.directory_ids)
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISREG(current.st_mode)
                or signature(current) != member.observed_signature):
            raise ChangedDuringScan("duplicate candidate changed after hashing")
    finally:
        os.close(parent)


def verify_root(path: str, expected: tuple[int, int]) -> None:
    """Ensure the named root still resolves to the original directory."""
    fd, _ = open_root(path)
    try:
        if identity(os.fstat(fd)) != expected:
            raise ChangedDuringScan("scan root replaced")
    finally:
        os.close(fd)


def inventory(root: str) -> dict:
    if not supported():
        raise RuntimeError("secure descriptor-based scanning requires Linux and /proc/self/fd")
    root_fd, root_path = open_root(root)
    stats = collections.Counter()
    errors: list[dict[str, str]] = []
    grouped: dict[tuple[int, str], list[Member]] = collections.defaultdict(list)

    def warn(parts: tuple[str, ...], error: BaseException) -> None:
        stats["errors"] += 1
        # No traceback, absolute OS paths or unescaped control characters in text.
        errors.append({
            "path": "/".join(parts) or ".",
            "error": (f"{type(error).__name__}: {error.strerror}" if isinstance(error, OSError)
                      else f"{type(error).__name__}: {error}"),
        })

    try:
        root_id = identity(os.fstat(root_fd))
        visited = {root_id}
        stack: list[tuple[tuple[str, ...], tuple[tuple[int, int], ...]]] = [((), ())]
        while stack:
            parts, ids = stack.pop()
            try:
                current_fd = reopen_directory(root_fd, parts, ids)
            except (OSError, ChangedDuringScan) as exc:
                warn(parts, exc)
                continue
            try:
                stats["directories"] += 1
                try:
                    directory_before = signature(os.fstat(current_fd))
                    names = sorted(os.listdir(current_fd))
                except OSError as exc:
                    warn(parts, exc)
                    continue
                children = []
                for name in names:
                    relative = (*parts, name)
                    try:
                        observed = os.stat(name, dir_fd=current_fd, follow_symlinks=False)
                        mode = observed.st_mode
                        if stat.S_ISLNK(mode):
                            stats["symlinks_skipped"] += 1
                        elif observed.st_dev != root_id[0]:
                            stats["cross_device_skipped"] += 1
                        elif stat.S_ISDIR(mode):
                            key = identity(observed)
                            if key in visited:
                                stats["directory_aliases_skipped"] += 1
                            else:
                                visited.add(key)
                                children.append((relative, (*ids, key)))
                        elif stat.S_ISREG(mode):
                            stats["files_seen"] += 1
                            # Empty files are genuine duplicates too; distinguish links.
                            digest = hash_regular(current_fd, name, observed)
                            stats["files_hashed"] += 1
                            stats["bytes_hashed"] += observed.st_size
                            grouped[(observed.st_size, digest)].append(
                                Member("/".join(relative), observed.st_dev, observed.st_ino,
                                       ids, signature(observed))
                            )
                        else:
                            stats["special_files_skipped"] += 1
                    except (OSError, ChangedDuringScan) as exc:
                        warn(relative, exc)
                try:
                    if signature(os.fstat(current_fd)) != directory_before:
                        raise ChangedDuringScan("directory changed while being listed or scanned")
                except (OSError, ChangedDuringScan) as exc:
                    warn(parts, exc)
                stack.extend(reversed(children))
            finally:
                os.close(current_fd)
        # This is a metadata recheck, not a second hash or atomic snapshot.
        # Do not report obsolete candidate paths after other files were read.
        try:
            verify_root(root_path, root_id)
            for key, members in grouped.items():
                if len(members) < 2:
                    continue
                valid_members = []
                for member in members:
                    try:
                        revalidate_member(root_fd, member)
                        valid_members.append(member)
                    except (OSError, ChangedDuringScan) as exc:
                        warn(tuple(member.path.split("/")), exc)
                grouped[key] = valid_members
            verify_root(root_path, root_id)
        except (OSError, ChangedDuringScan) as exc:
            warn((), exc)
            grouped.clear()
    finally:
        os.close(root_fd)

    groups = []
    for (size, digest), members in sorted(grouped.items()):
        if len(members) < 2:
            continue
        by_inode: dict[tuple[int, int], list[str]] = collections.defaultdict(list)
        for member in sorted(members, key=lambda m: m.path):
            by_inode[(member.device, member.inode)].append(member.path)
        # Group paths by inode without revealing unnecessary device/inode numbers.
        objects = sorted(by_inode.values())
        groups.append({
            "sha256": digest, "size_bytes": size, "path_count": len(members),
            "distinct_files": len(objects), "hardlinks_only": len(objects) == 1,
            "objects": objects,
        })

    counters = {key: stats[key] for key in (
        "directories", "files_seen", "files_hashed", "bytes_hashed",
        "symlinks_skipped", "special_files_skipped", "cross_device_skipped",
        "directory_aliases_skipped", "errors",
    )}
    return {
        "schema_version": 1, "root": root_path,
        "complete": not errors, "summary": counters,
        "duplicate_groups": groups,
        "errors": sorted(errors, key=lambda err: err["path"]),
    }


def print_text(report: dict) -> None:
    q = lambda value: json.dumps(value, ensure_ascii=True)
    print("Read-only duplicate inventory")
    print("Root:", q(report["root"]))
    print("Scan:", "finished (no errors detected within scope)" if report["complete"] else "incomplete (errors detected)")
    for key, value in report["summary"].items():
        print(f"  {key}: {value}")
    print(f"Identical-content groups: {len(report['duplicate_groups'])}")
    for group in report["duplicate_groups"]:
        print(f"\n{group['size_bytes']} bytes | SHA-256 {group['sha256']}")
        print(f"  {group['path_count']} paths, {group['distinct_files']} distinct inodes"
              + (" (hardlinks only)" if group["hardlinks_only"] else ""))
        for number, paths in enumerate(group["objects"], 1):
            print(f"  inode group {number}:")
            for path in paths:
                print("    " + q(path))
    for error in report["errors"]:
        print(f"Skipped {q(error['path'])}: {q(error['error'])}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="directory to inspect (must not contain symlink components)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    try:
        report = inventory(args.directory)
        if args.format == "json":
            print(json.dumps(report, ensure_ascii=True, indent=2))
        else:
            print_text(report)
        return 0 if report["complete"] else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print("Cannot scan: " + json.dumps(str(exc), ensure_ascii=True), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Cancelled; no complete inventory produced.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
