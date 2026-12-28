<!--
   SPDX-FileCopyrightText: 2026 ICS inc.
   SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Changelog

Notable changes per release. Per-commit history is in the GitHub releases
(auto-generated) and `git log`.

## 2.0.0 — in development (`develop` branch)

Major release for Yocto SBoM support and match-result semantics. The
companion icsbom 2.0.0 requires `ics_sbom_libs >= 2.0.0`.

### Added

- **Yocto recipe resolution and CPE inheritance** (#34, PR #46): runtime
  package docs carry no CPEs; each package's `GENERATED_FROM` edge now
  resolves to its recipe (by SPDXID inside the merged document, so the
  per-document `externalDocumentRefs` the tarball merge drops are not
  needed) and inherits the recipe's SECURITY CPE refs additively. Recipe
  docs excluded by a `-t` selection (e.g. `-t packages`) are parsed as
  metadata — indexed, then dropped — so packages mode resolves without
  changing what gets scanned. Shared home: `sbom_import/yocto_recipe.py`.
- **Fixed-in-build marking** (#35, PR #49): CVEs a recipe lists as
  patched ("CVEs fixed: ..." in `sourceInfo`) are extracted for resolved
  packages and delivered to the matcher via a documented side channel
  (`doc.fixed_in_build`: spdx_id → `FixedInBuild(cves, note)`; read with
  `getattr`, so non-Yocto documents and lookup-only paths are unaffected).
  `MatchResult.fixed_cves` (CVE number → resolution note) keeps every CVE
  visible per the downstream requirement; annotations are filtered to CVEs
  that actually matched.
- **Public database-completeness check** (PR #41, enables the icsbom `-s`
  guard for icsbom#17): `VulnerabilityDatabase.is_download_complete(src_name)`
  — safe to call after `create_database()`, which closes the connection.

### Changed

- **Match table caps per-package CVE enumeration** (icsbom#23):
  `create_match_table` takes `max_cves_per_package` (default 25; `None`
  disables). Cells past the cap are summarized as "…and N more
  (severity breakdown, including a fixed-in-build count)". Counts,
  severity columns, and the Totals row always report true numbers, and
  machine-readable outputs (CSV, VEX) keep complete lists. Honest Yocto
  coverage reaches ~9.7M CVE cells for one image scan, and rich's render
  path was measured exploding to 73 GB RSS before any file is written —
  the cap makes human surfaces navigable and renderable.
- **Counts and severity totals exclude fixed-in-build CVEs by default**
  (#35): `MatchResult.get_severity_info(include_fixed=False)`,
  `unfixed_cve_list`, and the CveMatcher dirty/clean classification and
  totals report unfixed CVEs; `stringify`, `csvify`, and the match table
  mark fixed entries "(fixed in build)" and report
  "N CVEs (M fixed in build)". `cve_list` itself stays complete, so
  consumers keep full visibility and output layers choose how to show it.
- **Tarball parsing keeps only what downstream reads** (#51): the merged
  aggregate from `_parse_tar` no longer retains `files`, `snippets`,
  `annotations`, or `extracted_licensing_info`, and `relationships` are
  collected internally for recipe resolution only. Measured on the Feb
  2024 raspberrypi4-64 export: parse peak RSS 0.36 → 0.31 GB with
  identical results (4,198 packages; 177 fixed-in-build, 4,195
  CPE-bearing — unchanged). Contract change: `parse()` on a tarball
  returns packages (+ the `fixed_in_build` side channel); single-file
  and directory parses are unchanged.

### Fixed

- **Shared-CPE assignment** (#44, PR #45): CVEs found for a CPE were
  assigned only to the first package carrying it (`break` in `process()`);
  the rest reported clean. Measured: 9 of 280 packages in one recipes
  scan (the gcc CPE shared by five packages, including `libgcc`). A
  prerequisite for #34, whose inheritance makes mass CPE sharing the norm.
  Adds the first tests for `cve_match`.
- **New-format Yocto export parsing** (#42, PR #43): Sept-2024+ exports
  (multi-tune directories with `by-hash` index copies) were parsed up to
  4× per document (968 "packages" instead of 242 in one export), with
  nondeterministic attribution. `_parse_tar` now skips index directories,
  dedups selected members, and dedups repeated `documentNamespace`s.
  Old-format results are unchanged (280 recipe packages; 4,197 unique
  package entries).

### Notes

- Known limitation (tracked in icsbom#23 / icsbom#24): full-coverage
  Yocto scans make reports very large — the text-report render was
  measured at 73 GB RSS / 70+ minutes incomplete on one image export
  (1.4 GB file when it completes). The libs side now caps match-table
  enumeration (`max_cves_per_package`, default 25); the downstream half
  (distinct-CVE summaries in icsbom reports, VEX-writer dedup in
  icsbom#24) is still pending.
- `-t recipes` mode remains supported; recipe docs scanned as entries
  carry no fixed-in-build annotations (runtime packages are the marked
  unit).

## Earlier releases

See the GitHub releases pages (auto-generated per release):

- <https://github.com/integratedcomputersolutions/ics-sbom-libs/releases>