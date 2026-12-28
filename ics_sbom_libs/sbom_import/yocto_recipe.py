# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""Yocto SPDX export helpers: recipe resolution, CPE inheritance, and fixed-in-build data.

ics-sbom-libs#34: Yocto exports carry the authoritative CPEs on the recipe documents
while the runtime package documents have none. Runtime packages relate to their recipe
through a GENERATED_FROM relationship whose target is
"DocumentRef-<name>:SPDXRef-Recipe-<name>". Resolution happens against the SPDXIDs of
packages already present in the (merged) document, so the per-document
externalDocumentRefs - which the tarball merge drops - are not needed.

ics-sbom-libs#35: recipe documents also carry the CVEs the build already patched in
their package-level ``sourceInfo`` ("CVEs fixed: ...", written by
create-spdx.bbclass). ``fixed_in_build_from_recipes`` extracts those CVE IDs for
resolved runtime packages so downstream layers can mark them as resolved.
"""

import copy
import logging
import re
from typing import NamedTuple

from spdx_tools.spdx.model import ExternalPackageRefCategory, RelationshipType

log = logging.getLogger(__name__)


def is_recipe_doc(member_name: str) -> bool:
    """Whether a tarball member name looks like a Yocto recipe document."""
    base = member_name.rsplit("/", 1)[-1]
    return base.startswith("recipe-") and base.endswith(".spdx.json")


def build_recipe_index(packages) -> dict:
    """Index packages by SPDXID; GENERATED_FROM targets resolve against it."""
    return {pkg.spdx_id: pkg for pkg in packages if pkg.spdx_id}


def resolve_recipe_packages(packages, relationships, recipe_index) -> dict:
    """Map each package's spdx_id to its recipe package, via GENERATED_FROM edges.

    Packages without an edge, or whose target is not in the index (e.g. the recipe
    documents were not part of the scan), are simply absent from the result.
    """
    edges: dict[str, list[str]] = {}
    for rel in relationships:
        if rel.relationship_type == RelationshipType.GENERATED_FROM:
            edges.setdefault(rel.spdx_element_id, []).append(rel.related_spdx_element_id)

    resolved: dict = {}
    for pkg in packages:
        for target in edges.get(pkg.spdx_id, ()):
            # Targets are "DocumentRef-<name>:SPDXRef-<id>" or a plain same-document SPDXID.
            recipe = recipe_index.get(target.rsplit(":", 1)[-1])
            if recipe is not None and recipe.spdx_id != pkg.spdx_id:
                resolved[pkg.spdx_id] = recipe
                break
    return resolved


def inherit_recipe_cpes(packages, recipe_index, relationships) -> int:
    """Copy each resolved recipe's CPE externalRefs onto its runtime packages.

    Additive: refs a package already has (by locator) are kept, and only SECURITY
    CPE refs are copied. Refs are copied, so later mutation (e.g. FilterList
    substitutions) cannot reach the recipe or sibling packages. Returns the number
    of packages that gained at least one CPE.
    """
    resolved = resolve_recipe_packages(packages, relationships, recipe_index)
    enriched = 0
    for pkg in packages:
        recipe = resolved.get(pkg.spdx_id)
        if recipe is None:
            continue
        if pkg.external_references is None:
            pkg.external_references = []
        existing = {ref.locator for ref in pkg.external_references}
        added = 0
        for ref in recipe.external_references:
            is_cpe = ref.category is ExternalPackageRefCategory.SECURITY and ref.reference_type.find("/cpe") != -1
            if is_cpe and ref.locator not in existing:
                pkg.external_references.append(copy.copy(ref))
                existing.add(ref.locator)
                added += 1
        if added:
            enriched += 1
    return enriched


# The create-spdx.bbclass convention is "CVEs fixed: CVE-X CVE-Y" in a recipe's
# sourceInfo. CVE IDs are extracted with the plain pattern from the issue spec so
# wording changes do not silently stop marking; this applies only to the
# machine-generated sourceInfo of recipes, never to runtime package text.
CVE_PATTERN = re.compile(r"CVE-\d+-\d+")


class FixedInBuild(NamedTuple):
    """A package's fixed-in-build data: the CVE numbers fixed in build, and a note
    explaining how they were resolved (recipe name plus its raw sourceInfo text)."""

    cves: tuple
    note: str


def fixed_in_build_from_recipes(packages, relationships, recipe_index) -> dict:
    """Map each resolved package's spdx_id to its FixedInBuild (ics-sbom-libs#35).

    Packages without a resolvable recipe, or whose recipe sourceInfo contains no CVE
    IDs, are absent from the result. The note preserves the recipe name and the raw
    sourceInfo so output layers (e.g. VEX justification) can explain how a CVE was
    resolved.
    """
    resolved = resolve_recipe_packages(packages, relationships, recipe_index)
    fixed: dict = {}
    for pkg in packages:
        recipe = resolved.get(pkg.spdx_id)
        if recipe is None or not recipe.source_info:
            continue
        cves = sorted(set(CVE_PATTERN.findall(recipe.source_info)))
        if not cves:
            continue
        fixed[pkg.spdx_id] = FixedInBuild(cves=tuple(cves), note=f"recipe {recipe.name}: {recipe.source_info}")
    return fixed
