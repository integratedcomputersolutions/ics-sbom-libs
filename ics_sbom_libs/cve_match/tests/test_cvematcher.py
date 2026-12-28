# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""Regression tests for CPE result assignment (ics-sbom-libs#44).

When several packages share a CPE, every one of them must receive the CVEs
found for that CPE. The assignment loop used to stop after the first package
(`break` in process()), so the rest reported clean — false negatives. These
tests mock find_cves_for_cpe so only the assignment logic is exercised.
"""

import datetime
import os
import unittest
from pathlib import Path
from unittest import mock

from spdx_tools.spdx.model import Actor as SPDXActor
from spdx_tools.spdx.model import ActorType as SPDXActorType
from spdx_tools.spdx.model import CreationInfo as SPDXCreationInfo
from spdx_tools.spdx.model import Document as SPDXDocument
from spdx_tools.spdx.model import ExternalPackageRef, ExternalPackageRefCategory
from spdx_tools.spdx.model import Package as SPDXPackage
from spdx_tools.spdx.model import SpdxNoAssertion

from ics_sbom_libs.cve_match import cvematcher
from ics_sbom_libs.cve_match.cpe_match_results import CpeMatchResult
from ics_sbom_libs.common.vulnerability import Vulnerability
from ics_sbom_libs.sbom_import.yocto_recipe import FixedInBuild

CPE1 = "cpe:2.3:a:test_vendor:alpha:1.0:*:*:*:*:*:*:*"
CPE2 = "cpe:2.3:a:test_vendor:beta:2.0:*:*:*:*:*:*:*"


def make_package(name, cpes, spdx_id=None):
    pkg = SPDXPackage(
        name=name,
        spdx_id=spdx_id or f"SPDXRef-Package-{name}",
        version="1.0",
        supplier=SpdxNoAssertion(),
        download_location=SpdxNoAssertion(),
    )
    pkg.external_references = [
        ExternalPackageRef(ExternalPackageRefCategory.SECURITY, "http://spdx.org/rdf/references/cpe23Type", cpe)
        for cpe in cpes
    ]
    return pkg


def make_document(*packages):
    creation_info = SPDXCreationInfo(
        spdx_version="SPDX-2.3",
        spdx_id="SPDXRef-DOCUMENT",
        name="test",
        document_namespace="com.test",
        creators=[SPDXActor(SPDXActorType.TOOL, "test")],
        created=datetime.datetime.now(datetime.timezone.utc),
    )
    doc = SPDXDocument(creation_info)
    doc.packages = list(packages)
    return doc


def make_vulnerability(number):
    vuln = Vulnerability()
    vuln.cve_number = number
    vuln.severity = "HIGH"
    return vuln


class AssignmentTestCase(unittest.TestCase):
    def setUp(self):
        # Serial mode keeps ordering deterministic.
        env = mock.patch.dict(os.environ, {"MATCH_USE_PARALLEL": "FALSE"})
        env.start()
        self.addCleanup(env.stop)

    def run_process(self, *packages, cve_by_cpe):
        doc = make_document(*packages)

        def finder(cpe, db_path):
            result = CpeMatchResult(cpe)
            for number in cve_by_cpe.get(cpe, []):
                result.append_cve(make_vulnerability(number))
            return result

        with mock.patch.object(cvematcher, "find_cves_for_cpe", side_effect=finder):
            results = cvematcher.process(doc, Path("/nonexistent.db"))
        return {r.name: [v.cve_number for v in r.cve_list] for r in results}

    def test_all_packages_sharing_a_cpe_get_the_cves(self):
        # The #44 regression: beta shares alpha's CPE and used to report clean.
        got = self.run_process(
            make_package("alpha", [CPE1]),
            make_package("beta", [CPE1]),
            make_package("gamma", [CPE2]),
            cve_by_cpe={CPE1: ["CVE-2024-0001", "CVE-2024-0002"], CPE2: ["CVE-2024-0003"]},
        )
        self.assertEqual(got["alpha"], ["CVE-2024-0001", "CVE-2024-0002"])
        self.assertEqual(got["beta"], ["CVE-2024-0001", "CVE-2024-0002"])
        self.assertEqual(got["gamma"], ["CVE-2024-0003"])

    def test_package_listing_a_cpe_twice_gets_the_cves_once(self):
        got = self.run_process(
            make_package("alpha", [CPE1, CPE1]),
            cve_by_cpe={CPE1: ["CVE-2024-0001", "CVE-2024-0002"]},
        )
        self.assertEqual(got["alpha"], ["CVE-2024-0001", "CVE-2024-0002"])

    def test_same_name_packages_get_the_cves_once(self):
        # match_results is keyed by name; two same-named packages sharing a CPE
        # collapse to one result and must not double-add.
        got = self.run_process(
            make_package("dup", [CPE1], spdx_id="SPDXRef-Package-dup-1"),
            make_package("dup", [CPE1], spdx_id="SPDXRef-Package-dup-2"),
            cve_by_cpe={CPE1: ["CVE-2024-0001"]},
        )
        self.assertEqual(got["dup"], ["CVE-2024-0001"])

    def test_single_package_cpe_unchanged(self):
        got = self.run_process(
            make_package("alpha", [CPE1]),
            cve_by_cpe={CPE1: ["CVE-2024-0001"]},
        )
        self.assertEqual(got["alpha"], ["CVE-2024-0001"])

    def test_package_with_two_cpes_gets_the_union(self):
        got = self.run_process(
            make_package("alpha", [CPE1, CPE2]),
            cve_by_cpe={CPE1: ["CVE-2024-0001"], CPE2: ["CVE-2024-0002"]},
        )
        self.assertEqual(sorted(got["alpha"]), ["CVE-2024-0001", "CVE-2024-0002"])

    def test_package_without_a_matching_cpe_stays_clean(self):
        got = self.run_process(
            make_package("alpha", [CPE1]),
            make_package("clean", [CPE2]),
            cve_by_cpe={CPE1: ["CVE-2024-0001"]},
        )
        self.assertEqual(got["alpha"], ["CVE-2024-0001"])
        self.assertEqual(got["clean"], [])


class FixedInBuildTestCase(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"MATCH_USE_PARALLEL": "FALSE"})
        env.start()
        self.addCleanup(env.stop)

    def test_process_annotates_matched_and_filters_unmatched(self):
        doc = make_document(make_package("alpha", [CPE1]))
        fixed = {
            "SPDXRef-Package-alpha": FixedInBuild(
                cves=("CVE-2024-0001", "CVE-2024-9999"),
                note="recipe alpha: CVEs fixed: CVE-2024-0001 CVE-2024-9999",
            )
        }

        def finder(cpe, db_path):
            result = CpeMatchResult(cpe)
            result.append_cve(make_vulnerability("CVE-2024-0001"))
            result.append_cve(make_vulnerability("CVE-2024-0002"))
            return result

        with mock.patch.object(cvematcher, "find_cves_for_cpe", side_effect=finder):
            results = cvematcher.process(doc, Path("/nonexistent.db"), fixed)
        alpha = {r.name: r for r in results}["alpha"]
        self.assertEqual(sorted(v.cve_number for v in alpha.cve_list), ["CVE-2024-0001", "CVE-2024-0002"])
        # CVE-2024-9999 never matched, so it must not carry an annotation.
        self.assertEqual(list(alpha.fixed_cves), ["CVE-2024-0001"])
        self.assertIn("recipe alpha", alpha.fixed_cves["CVE-2024-0001"])

    def test_matcher_counts_exclude_fixed(self):
        doc = make_document(make_package("alpha", [CPE1]), make_package("beta", [CPE1]))
        doc.fixed_in_build = {
            "SPDXRef-Package-alpha": FixedInBuild(
                ("CVE-2024-0001", "CVE-2024-0002"), "recipe alpha: CVEs fixed: CVE-2024-0001 CVE-2024-0002"
            ),
            "SPDXRef-Package-beta": FixedInBuild(("CVE-2024-0001",), "recipe beta: CVEs fixed: CVE-2024-0001"),
        }

        def finder(cpe, db_path):
            result = CpeMatchResult(cpe)
            result.append_cve(make_vulnerability("CVE-2024-0001"))
            result.append_cve(make_vulnerability("CVE-2024-0002"))
            return result

        matcher = cvematcher.CveMatcher(Path("/nonexistent.db"))
        matcher.spdx_document = doc
        with mock.patch.object(cvematcher, "find_cves_for_cpe", side_effect=finder):
            matcher.process()

        # alpha: every matched CVE fixed in build -> clean; beta: CVE-2024-0002 unfixed -> dirty.
        self.assertEqual(matcher.clean_package_count, 1)
        self.assertEqual(matcher.dirty_package_count, 1)
        self.assertEqual(matcher.total_cve_count, 1)
        alpha = next(r for r in matcher.result_list if r.name == "alpha")
        self.assertEqual(alpha.unfixed_cve_list, [])
        self.assertEqual(alpha.get_severity_info()["HIGH"], 0)
        self.assertEqual(alpha.get_severity_info(include_fixed=True)["HIGH"], 2)


if __name__ == "__main__":
    unittest.main()
