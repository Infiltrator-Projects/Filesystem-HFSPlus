# Filesystem-HFSPlus

> **Provider format boundary.** The repository owns HFS Plus and HFSX (including native catalog comparison and journalling modes). HFSX is not a separate provider; classic HFS is. Existing native probe recognises H+ version 4 and HX version 5 and the hosted formatter accepts both; the writable profile restrictions below still apply.

## 1. Purpose and format scope

Apple HFS Plus, distinct from classic HFS. This repository owns the format-specific implementation of `HFSPLUS.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

The volume header, allocation file, extents overflow and catalog B-tree define the volume. Interpret Unicode catalog keys and extent mappings according to the actual format, not HFS Pascal-name conventions.

## 3. Common V2 implementation and capabilities

The hosted descriptor exposes probe, mount, stat, directory enumeration, file read, create, write, truncate, remove, rename, volume query/label/format and extent mapping. The current clean-volume mutation engine creates files and directories, changes data-fork sizes, removes entries and renames within the supported catalogue; it repacks the native catalogue and extents B-trees and updates the allocation file. Journalled, inconsistent, locked and unsupported attribute profiles remain refused. The freestanding descriptor is read-only. Ordinary failed commits attempt staged-sector rollback; this is not a native journal or evidence of crash recovery. Repair and relocation execution are not advertised. The hosted formatter creates supported non-journalled HFS Plus and HFSX volumes. Exact native profile and consumer qualification remain separate. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

## 4. Integrity, mutation, allocation and recovery

A freestanding build is not a production BOOT handoff guarantee. Check profile masks, supported catalog features, resource forks and mutation limitations before claiming compatibility. For destructive operations, require the applicable exclusive writable host, durability contract and format-specific validation. Never silently substitute a kernel or FUSE driver or treat a rejected or unavailable operation as success. Preserve original disk-format semantics; relocation and recovery are separate from ordinary file I/O.

## 5. Build, installation and release

The target installation is `/System/Filesystems/HFSPLUS.so` and `/System/Resources/Documentation/Filesystem-HFSPlus.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-HFSPlus/actions/runs/45520343723) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-HFSPlus/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/hfsplus_module.c)
- [Native design](native/filesystems/hfsplus/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Original-format reference source](docs/HFSPlus.pdfstreams) and [PDF](docs/HFSPlus.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/HFSPlus-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.
