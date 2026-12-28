# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""Tests for Yocto recipe resolution and CPE inheritance (ics-sbom-libs#34).

Runtime package docs carry no CPEs; the recipe they were generated from does. The
parser resolves GENERATED_FROM edges against the recipe packages in the document
(metadata-loading recipe docs the selection excluded) and copies the recipe's CPE
refs onto the runtime packages, without making recipes scan results.
"""

import argparse
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from spdx_tools.spdx.model import ExternalPackageRef, ExternalPackageRefCategory
from spdx_tools.spdx.model import Package as SPDXPackage
from spdx_tools.spdx.model import Relationship, RelationshipType
from spdx_tools.spdx.model import SpdxNoAssertion

from ics_sbom_libs.sbom_import.parse_anything import FilteredParser
from ics_sbom_libs.sbom_import.yocto_recipe import (
    build_recipe_index,
    fixed_in_build_from_recipes,
    inherit_recipe_cpes,
    is_recipe_doc,
    resolve_recipe_packages,
)

CPE_TYPE = "http://spdx.org/rdf/references/cpe23Type"
ACL_CPE_1 = "cpe:2.3:a:test_vendor:libacl:2.3.2:*:*:*:*:*:*:*"
ACL_CPE_2 = "cpe:2.3:a:libacl_project:libacl:2.3.2:*:*:*:*:*:*:*"


def model_package(name, spdx_id, cpes=()):
    pkg = SPDXPackage(
        name=name,
        spdx_id=spdx_id,
        version="1.0",
        supplier=SpdxNoAssertion(),
        download_location=SpdxNoAssertion(),
    )
    pkg.external_references = [ExternalPackageRef(ExternalPackageRefCategory.SECURITY, CPE_TYPE, c) for c in cpes]
    return pkg


def make_doc(name, namespace, packages, relationships):
    return {
        "SPDXID": "SPDXRef-DOCUMENT",
        "spdxVersion": "SPDX-2.2",
        "dataLicense": "CC0-1.0",
        "name": name,
        "documentNamespace": namespace,
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "packages": packages,
        "relationships": relationships,
    }


def acl_recipe_doc():
    return make_doc(
        "recipe-libacl",
        "http://spdx.org/spdxdoc/recipe-libacl-aaa",
        packages=[{
            "SPDXID": "SPDXRef-Recipe-libacl",
            "name": "libacl",
            "versionInfo": "2.3.2",
            "downloadLocation": "NOASSERTION",
            "sourceInfo": "CVEs fixed: CVE-2021-1234",
            "externalRefs": [
                {"referenceCategory": "SECURITY", "referenceType": CPE_TYPE, "referenceLocator": ACL_CPE_1},
                {"referenceCategory": "SECURITY", "referenceType": CPE_TYPE, "referenceLocator": ACL_CPE_2},
            ],
        }],
        relationships=[{
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Recipe-libacl",
        }],
    )


def acl_package_doc():
    return make_doc(
        "libacl-rt",
        "http://spdx.org/spdxdoc/libacl-rt-ccc",
        packages=[{
            "SPDXID": "SPDXRef-Package-libacl-rt",
            "name": "libacl-rt",
            "versionInfo": "2.3.2",
            "downloadLocation": "NOASSERTION",
        }],
        relationships=[
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package-libacl-rt",
            },
            {
                "spdxElementId": "SPDXRef-Package-libacl-rt",
                "relationshipType": "GENERATED_FROM",
                "relatedSpdxElement": "DocumentRef-recipe-libacl:SPDXRef-Recipe-libacl",
            },
        ],
    )


def plain_package_doc():
    doc = acl_package_doc()
    doc["packages"][0]["SPDXID"] = "SPDXRef-Package-orphan"
    doc["packages"][0]["name"] = "orphan"
    doc["relationships"] = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-Package-orphan",
    }]
    return doc


def build_tar(path, entries):
    with tarfile.open(path, "w:gz") as tf:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                data = json.dumps(payload).encode()
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)


class YoctoResolutionTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def parse(self, entries, tar_dir_pattern=None, tar_name="t.tar.gz"):
        path = self.root / tar_name
        build_tar(path, entries)
        fp = FilteredParser()
        fp.process_args(
            argparse.Namespace(
                tar_dir_pattern=tar_dir_pattern,
                regex_pattern=None,
                filter_file=Path("/nonexistent"),
                write_filters=None,
            )
        )
        return fp.parse(path)

    @staticmethod
    def by_name(doc):
        return {p.name: p for p in doc.packages}

    @staticmethod
    def locators(pkg):
        return sorted(ref.locator for ref in pkg.external_references)


class TestHelpers(YoctoResolutionTestCase):
    def test_is_recipe_doc(self):
        self.assertTrue(is_recipe_doc("spdx/m/recipes/recipe-libacl.spdx.json"))
        self.assertTrue(is_recipe_doc("x86_64/recipes/recipe-libacl.spdx.json"))
        self.assertFalse(is_recipe_doc("spdx/m/packages/libacl.spdx.json"))
        self.assertFalse(is_recipe_doc("recipes/recipe-libacl.txt"))
        self.assertFalse(is_recipe_doc("recipe-libacl.spdx.json.bak"))

    def test_resolve_finds_recipe_by_edge_target_tail(self):
        recipe = model_package("libacl", "SPDXRef-Recipe-libacl")
        pkg = model_package("libacl-rt", "SPDXRef-Package-libacl-rt")
        index = build_recipe_index([recipe])
        rels = [
            Relationship(
                "SPDXRef-Package-libacl-rt",
                RelationshipType.GENERATED_FROM,
                "DocumentRef-recipe-libacl:SPDXRef-Recipe-libacl",
            )
        ]
        resolved = resolve_recipe_packages([pkg], rels, index)
        self.assertEqual(resolved, {"SPDXRef-Package-libacl-rt": recipe})

    def test_resolve_dangling_target_is_skipped(self):
        pkg = model_package("libacl-rt", "SPDXRef-Package-libacl-rt")
        rels = [
            Relationship(
                "SPDXRef-Package-libacl-rt",
                RelationshipType.GENERATED_FROM,
                "DocumentRef-recipe-libacl:SPDXRef-Recipe-libacl",
            )
        ]
        self.assertEqual(resolve_recipe_packages([pkg], [], build_recipe_index([])), {})
        self.assertEqual(resolve_recipe_packages([pkg], rels, {}), {})

    def test_inherit_is_additive_and_dedups_by_locator(self):
        recipe = model_package("libacl", "SPDXRef-Recipe-libacl", cpes=[ACL_CPE_1, ACL_CPE_2])
        pkg = model_package("libacl-rt", "SPDXRef-Package-libacl-rt", cpes=[ACL_CPE_1])
        rels = [
            Relationship(
                "SPDXRef-Package-libacl-rt",
                RelationshipType.GENERATED_FROM,
                "DocumentRef-recipe-libacl:SPDXRef-Recipe-libacl",
            )
        ]
        enriched = inherit_recipe_cpes([pkg], {"SPDXRef-Recipe-libacl": recipe}, rels)
        self.assertEqual(enriched, 1)
        self.assertEqual(self.locators(pkg), sorted([ACL_CPE_1, ACL_CPE_2]))

    def test_inherit_copies_refs_so_mutation_is_isolated(self):
        recipe = model_package("libacl", "SPDXRef-Recipe-libacl", cpes=[ACL_CPE_1])
        pkg = model_package("libacl-rt", "SPDXRef-Package-libacl-rt")
        rels = [
            Relationship(
                "SPDXRef-Package-libacl-rt",
                RelationshipType.GENERATED_FROM,
                "DocumentRef-recipe-libacl:SPDXRef-Recipe-libacl",
            )
        ]
        inherit_recipe_cpes([pkg], {"SPDXRef-Recipe-libacl": recipe}, rels)
        pkg.external_references[0].locator = "cpe:2.3:a:mutated:x:1.0:*:*:*:*:*:*:*"
        self.assertEqual(recipe.external_references[0].locator, ACL_CPE_1)

    def test_inherit_skips_non_cpe_security_refs(self):
        recipe = SPDXPackage(
            name="libacl",
            spdx_id="SPDXRef-Recipe-libacl",
            version="2.3.2",
            supplier=SpdxNoAssertion(),
            download_location=SpdxNoAssertion(),
        )
        recipe.external_references = [
            ExternalPackageRef(
                ExternalPackageRefCategory.SECURITY,
                "http://spdx.org/rdf/references/advisoryType",
                "https://example.org/advisory",
            ),
            ExternalPackageRef(ExternalPackageRefCategory.SECURITY, CPE_TYPE, ACL_CPE_1),
        ]
        pkg = model_package("libacl-rt", "SPDXRef-Package-libacl-rt")
        rels = [
            Relationship(
                "SPDXRef-Package-libacl-rt",
                RelationshipType.GENERATED_FROM,
                "DocumentRef-recipe-libacl:SPDXRef-Recipe-libacl",
            )
        ]
        enriched = inherit_recipe_cpes([pkg], {"SPDXRef-Recipe-libacl": recipe}, rels)
        self.assertEqual(enriched, 1)
        self.assertEqual(self.locators(pkg), [ACL_CPE_1])


class TestTarballIntegration(YoctoResolutionTestCase):
    OLD_STYLE = [
        ("spdx/m", "dir", None),
        ("spdx/m/recipes", "dir", None),
        ("spdx/m/recipes/recipe-libacl.spdx.json", "file", acl_recipe_doc()),
        ("spdx/m/packages", "dir", None),
        ("spdx/m/packages/libacl-rt.spdx.json", "file", acl_package_doc()),
    ]

    def test_packages_mode_inherits_cpes_from_metadata_recipes(self):
        doc = self.parse(self.OLD_STYLE, "packages")
        pkgs = self.by_name(doc)
        # The recipe doc was metadata: indexed, then dropped - never a scan result.
        self.assertEqual(sorted(pkgs), ["libacl-rt"])
        self.assertEqual(self.locators(pkgs["libacl-rt"]), sorted([ACL_CPE_1, ACL_CPE_2]))
        # The package keeps its own identity.
        self.assertEqual(pkgs["libacl-rt"].version, "2.3.2")

    def test_recipes_mode_scans_recipes_without_loading_metadata(self):
        doc = self.parse(self.OLD_STYLE, "recipes")
        pkgs = self.by_name(doc)
        self.assertEqual(sorted(pkgs), ["libacl"])
        self.assertEqual(self.locators(pkgs["libacl"]), sorted([ACL_CPE_1, ACL_CPE_2]))

    def test_default_mode_resolves_against_selected_recipes(self):
        doc = self.parse(self.OLD_STYLE, None)
        pkgs = self.by_name(doc)
        self.assertEqual(sorted(pkgs), ["libacl", "libacl-rt"])
        self.assertEqual(self.locators(pkgs["libacl-rt"]), sorted([ACL_CPE_1, ACL_CPE_2]))

    def test_new_layout_reads_each_recipe_once(self):
        by_hash = "by-hash/x86_64/sstate:acl:x86_64-linux:2.3.2:r0:x86_64:12/recipe-libacl.spdx.json"
        entries = [
            ("x86_64", "dir", None),
            ("x86_64/recipes", "dir", None),
            ("x86_64/recipes/recipe-libacl.spdx.json", "file", acl_recipe_doc()),
            ("x86_64/packages", "dir", None),
            ("x86_64/packages/libacl-rt.spdx.json", "file", acl_package_doc()),
            ("by-hash/x86_64/sstate:acl:x86_64-linux:2.3.2:r0:x86_64:12", "dir", None),
            (by_hash, "file", acl_recipe_doc()),
        ]
        with self.assertLogs("ics_sbom_libs.sbom_import.parse_anything", level="DEBUG") as logs:
            doc = self.parse(entries, "packages")
        pkgs = self.by_name(doc)
        self.assertEqual(sorted(pkgs), ["libacl-rt"])
        self.assertEqual(self.locators(pkgs["libacl-rt"]), sorted([ACL_CPE_1, ACL_CPE_2]))
        # The by-hash copy is an index dir, and the tune copy is the only metadata doc read.
        self.assertTrue(any("1 recipe documents read as metadata" in line for line in logs.output))

    def test_non_yocto_document_is_unchanged(self):
        entries = [
            ("plain", "dir", None),
            ("plain/orphan.spdx.json", "file", plain_package_doc()),
        ]
        doc = self.parse(entries, None)
        pkgs = self.by_name(doc)
        self.assertEqual(sorted(pkgs), ["orphan"])
        self.assertEqual(pkgs["orphan"].external_references, [])
        self.assertFalse(hasattr(doc, "fixed_in_build"))

    def test_packages_mode_marks_fixed_in_build(self):
        doc = self.parse(self.OLD_STYLE, "packages")
        fixed = getattr(doc, "fixed_in_build", {})
        self.assertIn("SPDXRef-Package-libacl-rt", fixed)
        entry = fixed["SPDXRef-Package-libacl-rt"]
        self.assertEqual(entry.cves, ("CVE-2021-1234",))
        self.assertIn("libacl", entry.note)
        self.assertIn("CVE-2021-1234", entry.note)

    def test_default_mode_marks_runtime_packages(self):
        doc = self.parse(self.OLD_STYLE, None)
        fixed = getattr(doc, "fixed_in_build", {})
        self.assertEqual(fixed["SPDXRef-Package-libacl-rt"].cves, ("CVE-2021-1234",))

    def test_recipes_mode_has_no_runtime_packages_to_mark(self):
        # Recipe docs are scan entries here and carry no GENERATED_FROM edge, so there
        # is nothing to annotate; the attribute is simply absent.
        doc = self.parse(self.OLD_STYLE, "recipes")
        self.assertFalse(getattr(doc, "fixed_in_build", {}))

    def test_merged_document_keeps_only_packages(self):
        # ics-sbom-libs#51: the tarball aggregate must not carry the collections
        # nothing downstream reads; relationships are resolution-internal only.
        doc = self.parse(self.OLD_STYLE, "packages")
        self.assertEqual(len(doc.packages), 1)
        self.assertEqual(len(doc.files), 0)
        self.assertEqual(len(doc.snippets), 0)
        self.assertEqual(len(doc.annotations), 0)
        self.assertEqual(len(doc.extracted_licensing_info), 0)
        self.assertEqual(len(doc.relationships), 0)


class TestFixedInBuildExtraction(unittest.TestCase):
    def setUp(self):
        self.recipe = model_package("libfoo", "SPDXRef-Recipe-libfoo")
        self.pkg = model_package("libfoo-rt", "SPDXRef-Package-libfoo-rt")
        self.rels = [
            Relationship(
                "SPDXRef-Package-libfoo-rt",
                RelationshipType.GENERATED_FROM,
                "DocumentRef-recipe-libfoo:SPDXRef-Recipe-libfoo",
            )
        ]
        self.index = {"SPDXRef-Recipe-libfoo": self.recipe}

    def test_extracts_multiple_cves_sorted_and_deduped_with_note(self):
        self.recipe.source_info = "CVEs fixed: CVE-2022-33099 CVE-2022-28805 CVE-2022-28805"
        fixed = fixed_in_build_from_recipes([self.pkg], self.rels, self.index)
        entry = fixed["SPDXRef-Package-libfoo-rt"]
        self.assertEqual(entry.cves, ("CVE-2022-28805", "CVE-2022-33099"))
        self.assertIn("libfoo", entry.note)
        self.assertIn(self.recipe.source_info, entry.note)

    def test_no_cve_ids_yields_no_entry(self):
        self.recipe.source_info = "Some free text without identifiers"
        self.assertEqual(fixed_in_build_from_recipes([self.pkg], self.rels, self.index), {})

    def test_missing_source_info_yields_no_entry(self):
        self.recipe.source_info = None
        self.assertEqual(fixed_in_build_from_recipes([self.pkg], self.rels, self.index), {})

    def test_long_cve_identifiers(self):
        self.recipe.source_info = "CVEs fixed: CVE-2019-1010204"
        fixed = fixed_in_build_from_recipes([self.pkg], self.rels, self.index)
        self.assertEqual(fixed["SPDXRef-Package-libfoo-rt"].cves, ("CVE-2019-1010204",))

    def test_unresolved_package_yields_no_entry(self):
        self.recipe.source_info = "CVEs fixed: CVE-2022-28805"
        self.assertEqual(fixed_in_build_from_recipes([self.pkg], [], self.index), {})


if __name__ == "__main__":
    unittest.main()
