import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dupe_inventory as di

SCRIPT = pathlib.Path(di.__file__).resolve()


def invoke(root, *args):
    return subprocess.run([sys.executable, str(SCRIPT), str(root), *args],
                          capture_output=True, text=True, timeout=10)


@unittest.skipUnless(di.supported(), "requires secure Linux implementation")
class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)
        self.root = self.base / "fictional"
        self.root.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def add(self, p, content=b"fictional example"):
        target = self.root / p
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return target

    def report(self):
        proc = invoke(self.root, "--format", "json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_same_bytes_and_distinct_content_same_size(self):
        a = self.add("A.bin", b"abcd")
        b = self.add("nested/B.bin", b"abcd")
        c = self.add("C.bin", b"abce")
        before = {p: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                  for p in (a, b, c)}
        report = self.report()
        self.assertTrue(report["complete"])
        self.assertEqual(report["summary"]["files_hashed"], 3)
        group, = report["duplicate_groups"]
        self.assertEqual(group["sha256"], hashlib.sha256(b"abcd").hexdigest())
        self.assertEqual(group["objects"], [["A.bin"], ["nested/B.bin"]])
        self.assertEqual(group["distinct_files"], 2)
        self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                                 for p in (a, b, c)})

    def test_hardlinks_distinguish_inode_and_real_copy(self):
        a = self.add("one")
        os.link(a, self.root / "alias")
        self.add("copy")
        group, = self.report()["duplicate_groups"]
        self.assertEqual(group["path_count"], 3)
        self.assertEqual(group["distinct_files"], 2)
        self.assertIn(["alias", "one"], group["objects"])
        self.assertFalse(group["hardlinks_only"])
        (self.root / "copy").unlink()
        group, = self.report()["duplicate_groups"]
        self.assertTrue(group["hardlinks_only"])
        self.assertEqual(group["distinct_files"], 1)

    def test_symlinks_and_fifo_excluded(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret-like-test.txt").write_bytes(b"fictional example")
        self.add("one")
        os.symlink(outside, self.root / "dir-link")
        os.symlink(outside / "secret-like-test.txt", self.root / "file-link")
        os.symlink("missing", self.root / "broken-link")
        os.mkfifo(self.root / "fifo")
        report = self.report()
        self.assertEqual(report["summary"]["symlinks_skipped"], 3)
        self.assertEqual(report["summary"]["special_files_skipped"], 1)
        self.assertEqual(report["summary"]["files_hashed"], 1)
        self.assertEqual(report["duplicate_groups"], [])

    def test_symlinked_root_and_ancestor_fail_closed(self):
        link = self.base / "redirect"
        os.symlink(self.root, link)
        nested = self.root / "child"
        nested.mkdir()
        for root in (link, link / "child"):
            proc = invoke(root, "--format", "json")
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stdout, "")

    def test_inaccessible_file_and_directory_partial(self):
        if os.geteuid() == 0:
            self.skipTest("root can read chmod-000 entries")
        a = self.add("unreadable")
        d = self.root / "inaccessible"
        d.mkdir()
        (d / "hidden.txt").write_bytes(b"fictional")
        self.add("readable")
        a.chmod(0)
        d.chmod(0)
        try:
            proc = invoke(self.root, "--format", "json")
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["complete"])
            self.assertEqual(report["summary"]["files_hashed"], 1)
            self.assertEqual({e["path"] for e in report["errors"]},
                             {"inaccessible", "unreadable"})
        finally:
            a.chmod(0o600)
            d.chmod(0o700)

    def test_empty_files_and_newline_filename(self):
        self.add("empty\nline", b"")
        self.add("nested/also-empty", b"")
        group, = self.report()["duplicate_groups"]
        self.assertEqual(group["size_bytes"], 0)
        self.assertEqual(group["sha256"], hashlib.sha256(b"").hexdigest())
        proc = invoke(self.root)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('"empty\\nline"', proc.stdout)
        self.assertNotIn("empty\nline", proc.stdout)

    def test_replaced_regular_with_symlink_after_stat_rejected(self):
        a = self.add("victim", b"a")
        outside = self.base / "outside"
        outside.write_bytes(b"b")
        fd = os.open(self.root, di.dir_flags())
        try:
            seen = os.stat("victim", dir_fd=fd, follow_symlinks=False)
            a.unlink()
            os.symlink(outside, a)
            with self.assertRaises(di.ChangedDuringScan):
                di.hash_regular(fd, "victim", seen)
        finally:
            os.close(fd)

    def test_replaced_regular_with_fifo_after_stat_rejected(self):
        a = self.add("victim", b"a")
        fd = os.open(self.root, di.dir_flags())
        try:
            seen = os.stat("victim", dir_fd=fd, follow_symlinks=False)
            a.unlink()
            os.mkfifo(a)
            with self.assertRaises(di.ChangedDuringScan):
                di.hash_regular(fd, "victim", seen)
        finally:
            os.close(fd)

    def test_change_during_hash_detected(self):
        a = self.add("victim", b"abcdef")
        fd = os.open(self.root, di.dir_flags())
        read = os.read
        try:
            seen = os.stat("victim", dir_fd=fd, follow_symlinks=False)
            def mutate_and_read(filefd, size):
                a.write_bytes(b"abcdef-extra")
                return read(filefd, size)
            with patch.object(di.os, "read", side_effect=mutate_and_read):
                with self.assertRaises(di.ChangedDuringScan):
                    di.hash_regular(fd, "victim", seen)
        finally:
            os.close(fd)

    def test_directory_replaced_after_discovery_rejected(self):
        child = self.root / "subdir"
        child.mkdir()
        fd = os.open(self.root, di.dir_flags())
        try:
            seen = os.stat("subdir", dir_fd=fd, follow_symlinks=False)
            child.rename(self.root / "old")
            child.mkdir()
            with self.assertRaises(di.ChangedDuringScan):
                di.reopen_directory(fd, ("subdir",), (di.identity(seen),))
        finally:
            os.close(fd)

    def test_empty_root_and_root_not_directory(self):
        self.assertEqual(self.report()["duplicate_groups"], [])
        a = self.add("plain-file")
        self.assertEqual(invoke(a).returncode, 2)

    def test_parent_components_rejected(self):
        r = invoke(str(self.root) + "/../fictional")
        self.assertEqual(r.returncode, 2)

    def test_deterministic_identical_output(self):
        self.add("b", b"same")
        self.add("a", b"same")
        p = invoke(self.root, "--format", "json")
        q = invoke(self.root, "--format", "json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, q.stdout)

    def test_unsupported_platform_refuses_scan(self):
        with patch.object(di, "supported", return_value=False):
            with self.assertRaises(RuntimeError):
                di.inventory(str(self.root))

    def test_empty_argument_does_not_scan_working_directory(self):
        proc = invoke("", "--format", "json")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("directory must not be empty", proc.stderr)

    def test_stale_duplicate_member_omitted_at_end(self):
        a = self.add("a", b"same")
        self.add("b", b"same")
        self.add("c", b"same")
        original = di.hash_regular
        def mutate_after_hash(parent, name, seen):
            digest = original(parent, name, seen)
            if name == "c":
                a.write_bytes(b"new and longer")
            return digest
        with patch.object(di, "hash_regular", side_effect=mutate_after_hash):
            report = di.inventory(str(self.root))
        self.assertFalse(report["complete"])
        self.assertIn("a", {e["path"] for e in report["errors"]})
        group, = report["duplicate_groups"]
        self.assertEqual(group["objects"], [["b"], ["c"]])
        self.assertEqual(report["summary"]["files_hashed"], 3)

    def test_stale_duplicate_pair_disappears_after_symlink_replacement(self):
        a = self.add("a", b"same")
        self.add("b", b"same")
        outside = self.base / "outside"
        outside.write_bytes(b"same")
        original = di.hash_regular
        def mutate_after_hash(parent, name, seen):
            digest = original(parent, name, seen)
            if name == "b":
                a.unlink()
                os.symlink(outside, a)
            return digest
        with patch.object(di, "hash_regular", side_effect=mutate_after_hash):
            report = di.inventory(str(self.root))
        self.assertFalse(report["complete"])
        self.assertEqual(report["duplicate_groups"], [])
        self.assertIn("a", {e["path"] for e in report["errors"]})

    def test_candidate_parent_replaced_before_final_revalidation(self):
        self.add("a/first", b"same")
        self.add("b/second", b"same")
        original = di.hash_regular
        def mutate_after_hash(parent, name, seen):
            digest = original(parent, name, seen)
            if name == "second":
                (self.root / "a").rename(self.base / "old_a")
                (self.root / "a").mkdir()
                (self.root / "a" / "first").write_bytes(b"same")
            return digest
        with patch.object(di, "hash_regular", side_effect=mutate_after_hash):
            report = di.inventory(str(self.root))
        self.assertFalse(report["complete"])
        self.assertEqual(report["duplicate_groups"], [])
        self.assertIn("a/first", {e["path"] for e in report["errors"]})

    def test_named_root_replaced_before_final_revalidation(self):
        self.add("a", b"same")
        self.add("b", b"same")
        original = di.hash_regular
        def mutate_after_hash(parent, name, seen):
            digest = original(parent, name, seen)
            if name == "b":
                self.root.rename(self.base / "old_root")
                self.root.mkdir()
            return digest
        with patch.object(di, "hash_regular", side_effect=mutate_after_hash):
            report = di.inventory(str(self.root))
        self.assertFalse(report["complete"])
        self.assertEqual(report["duplicate_groups"], [])
        self.assertIn(".", {e["path"] for e in report["errors"]})

    def test_new_entry_during_listing_produces_warning(self):
        self.add("a", b"same")
        self.add("b", b"same")
        original = di.os.listdir
        def mutate_after_listing(fd):
            names = original(fd)
            self.add("new", b"same")
            return names
        # Patching listdir also changes its identity in supports_fd; platform
        # support is independently checked by the test class decorator.
        with patch.object(di, "supported", return_value=True), \
                patch.object(di.os, "listdir", side_effect=mutate_after_listing):
            report = di.inventory(str(self.root))
        self.assertFalse(report["complete"])
        self.assertEqual(report["summary"]["files_hashed"], 2)
        self.assertTrue(any(e["path"] == "." and "directory changed" in e["error"]
                            for e in report["errors"]))

    def test_chunk_boundaries(self):
        data = bytes(range(256)) * 4097
        self.add("a", data)
        self.add("b", data)
        group, = self.report()["duplicate_groups"]
        self.assertEqual(group["sha256"], hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    unittest.main()
