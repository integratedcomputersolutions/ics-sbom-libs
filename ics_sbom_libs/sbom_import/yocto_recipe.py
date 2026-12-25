# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""Yocto SPDX export helpers: recipe resolution and CPE inheritance (ics-sbom-libs#34).

Yocto exports carry the authoritative CPEs on the recipe documents while the runtime
package documents have none. Runtime packages relate to their recipe through a
GENERATED_FROM relationship whose target is "DocumentRef-<name>:SPDXRef-Recipe-<name>".
Resolution happens against the SPDXIDs of packages already present in the (merged)
document, so the per-document externalDocumentRefs - which the tarball merge drops -
are not needed.
"""

import copy
import logging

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
