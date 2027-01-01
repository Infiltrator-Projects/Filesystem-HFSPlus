# Filesystem-HFSPlus

## Offline engineering handbook

The [HFS Plus handbook](docs/HFSPlus.pdf) explores **Unicode catalogue and fork extents**. Its 40 pages include a worked image, annotated source, field tables, I/O traces, recovery exercises and a linked index.

The lab pins the provider source at [39aaa6d8b49b](https://github.com/Infiltrator-Projects/Filesystem-HFSPlus/tree/39aaa6d8b49b6d50d8423379be0402f98e730cd6). It exercises the stated geometry. The project’s qualification limits still apply.

Save the original PDF and extract the attached `workshop.zip`. With the Linux development tools listed in the lab, run these commands from the checkout root using a fresh study directory.

```sh
mkdir study
pdfdetach -save 1 -o study/workshop.zip docs/HFSPlus.pdf
cd study
unzip -q workshop.zip
sh run.sh
python3 construct.py empty
python3 construct.py example
cmp example.img specimen.img
```

The Python constructors use the recorded sector placements for this example. The separate compiled exercise calculates the layout through the formatter. Both work on new regular files without network access. See `START.txt` and `ORIGIN` in the attachment for prerequisites and source revisions.

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, exact source revision, geometry, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


> **Provider format boundary.** The repository owns HFS Plus and HFSX (including native catalog comparison and journalling modes). HFSX is not a separate provider; classic HFS is. Existing native probe recognises H+ version 4 and HX version 5 and the hosted formatter accepts both; the writable profile restrictions below still apply.

## 1. Purpose and format scope

Apple HFS Plus, distinct from classic HFS. This repository owns the format-specific implementation of `HFSPLUS.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

The volume header, allocation file, extents overflow and catalog B-tree define the volume. Interpret Unicode catalog keys and extent mappings according to the actual format, not HFS Pascal-name conventions.

## 3. Common V2 implementation and capabilities

The hosted descriptor exposes probe, mount, stat, directory enumeration, file read, create, write, truncate, remove, rename, volume query/label/format and extent mapping. The current clean-volume mutation engine creates files and directories, changes data-fork sizes, removes entries and renames within the supported catalogue; it repacks the native catalogue and extents B-trees and updates the allocation file. Journalled, inconsistent, locked and unsupported attribute profiles remain refused. The freestanding descriptor is read-only. Ordinary failed commits attempt staged-sector rollback; this is not a native journal or evidence of crash recovery. Hosted relocation can plan against a read-only session and requires exclusive durable access for execution. The same catalogue, attribute and journal checks apply in both stages. General repair remains unavailable. The hosted formatter creates supported non-journalled HFS Plus and HFSX volumes. Exact native profile and consumer qualification remain separate. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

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
- [Earlier compact edition drawing source](docs/HFSPlus.pdfstreams) and [PDF](docs/HFSPlus.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/HFSPlus-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.

## Common V2 format choices

The default remains journalled HFS+. The formatter also offers ordinary
HFS+ and the four combinations of HFSX catalogue comparison and journalling.
The HFSX choices write version 5 volumes. HFS+ uses version 4. The high bits
of the formatter selector never become part of the disk signature. Direct
selectors 4 and 5 still accept explicit options. When options accompany a
preset, their comparison and journal flags must agree with it.
