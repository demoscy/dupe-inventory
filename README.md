# dupe-inventory 0.1.1

A small, transparent, **read-only** CLI for finding byte-identical files in a chosen
directory tree. It prints evidence, never recommends a particular original,
never deletes, renames, uploads, or writes to the scanned tree, never makes
direct network requests, and has no third-party dependencies.

## Requirements

Python 3.10+ on Linux with a mounted `/proc/self/fd` (tested on Fedora).
Windows users can run it inside WSL2 on a supported Linux filesystem; WSL/NTFS
and macOS have not been tested. Native Windows and other non-Linux systems fail
closed: there is deliberately no weaker fallback using ordinary pathname opens.

## Use

```sh
python3 dupe_inventory.py '/path/to/folder'
python3 dupe_inventory.py '/path/to/folder' --format json
python3 dupe_inventory.py --version
```

Use an ordinary account and an explicitly selected nonempty directory argument.
Use `.` deliberately if you intend to scan the working directory. Avoid scanning a
live production system or an entire mounted disk. The program reads every
regular file in scope and hashes each byte with SHA-256. This can be slow,
especially on large disks. It does not check for visually similar images,
matching filenames, or version histories. It does not estimate recoverable
space: separate paths can share an inode (hard links), compression, snapshots
or reflinks, and an actual deletion might not free the expected bytes.
The JSON field `objects` is a list of path lists; paths within one list share
an observed inode. The same SHA-256 digest and size identifies a candidate
identical-content group with negligible theoretical collision risk. Empty
files are included. A successful result is not a recommendation to delete.

The scan stays on the root device and skips symbolic links, directory aliases,
special files and different-device mount points. Same-device bind mounts cannot
always be identified. It checks every root component and previously observed
directory using descriptor-relative operations and `O_NOFOLLOW`; on Linux it
pins a regular file with `O_PATH` and reads that checked descriptor through
`/proc/self/fd`. Inode, type, size, link count and modification/change timestamps
are rechecked before/after hashing. Candidate duplicate paths and their parent
directory identities are revalidated by metadata at the end; candidates that
fail revalidation are omitted with a warning, and groups with fewer than two
remaining paths disappear. The scan also checks the named root identity and
whether directory metadata changes while a directory is listed or scanned.
Detected changes produce warnings. `files_hashed` and `bytes_hashed` count
successful hash operations, including candidates later omitted by revalidation.
The filesystem is not an atomic snapshot: an entry may change after its final
check, new entries may arrive after listing, and unusual filesystems may not
expose reliable timestamps or inode identities. The final revalidation does
not rehash content or re-list directories. `complete: true` means only that no
errors were detected within the declared scope; it is not proof of a stable or
exhaustive point-in-time view. Reported paths can become stale. Read access
may update atime through the OS. The inventory does not modify bytes, permissions or names and does not
make direct network requests, but reading a cloud-mounted/remote filesystem
can trigger its own provider's retrieval. For local-only work, choose a local
filesystem. Treat reports as private: names and file fingerprints may be sensitive.

Exit status: 0 finished without detected errors within the declared scope;
1 partial due to unreadable, changed or failed entries; 2 invalid input, unavailable platform, or root access
failure; 130 user interruption. Intentional exclusions are counted but don't
make an otherwise error-free in-scope scan partial.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Tests create and inspect only temporary fictional files; they never use a real
home directory, credentials, cloud service, or user dataset. License: MIT.

## Development and maintenance

This project was created with AI-assisted development and testing under the direction of Dimos Galatakis. Report reproducible issues with synthetic examples, not private system reports or personal file inventories.
