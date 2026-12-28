# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""MatchResult fixed-in-build behavior (ics-sbom-libs#35).

Fixed-in-build CVEs stay in cve_list (downstream consumers keep every CVE and mark
resolved ones with a note), while counts and severity totals exclude them by default.
"""

import unittest

from ics_sbom_libs.cve_match.matchresult import MatchResult
from ics_sbom_libs.common.vulnerability import Vulnerability


def make_vuln(number, severity="HIGH"):
    v = Vulnerability()
    v.cve_number = number
    v.severity = severity
    return v


class MatchResultFixedTestCase(unittest.TestCase):
    def setUp(self):
        self.m = MatchResult("libacl", "2.3.2")
        self.m.append_cve(make_vuln("CVE-2021-1234"))
        self.m.append_cve(make_vuln("CVE-2022-5678"))
        self.m.fixed_cves = {"CVE-2021-1234": "recipe libacl: CVEs fixed: CVE-2021-1234"}

    def test_severity_counts_exclude_fixed_by_default(self):
        self.assertEqual(self.m.get_severity_info()["HIGH"], 1)
        self.assertEqual(self.m.get_severity_info(include_fixed=True)["HIGH"], 2)

    def test_unfixed_cve_list(self):
        self.assertEqual([v.cve_number for v in self.m.unfixed_cve_list], ["CVE-2022-5678"])

    def test_unfixed_cve_list_is_cve_list_when_nothing_fixed(self):
        m = MatchResult("clean", "1.0")
        v = make_vuln("CVE-2022-5678")
        m.append_cve(v)
        self.assertIs(m.unfixed_cve_list, m.cve_list)

    def test_stringify_reports_fixed_count_and_marks_entries(self):
        s = self.m.stringify
        self.assertIn("Has 1 CVEs (1 fixed in build)", s)
        self.assertIn("CVE-2021-1234 (fixed in build)", s)
        self.assertNotIn("CVE-2022-5678 (fixed in build)", s)

    def test_stringify_unchanged_without_fixed_cves(self):
        m = MatchResult("clean", "1.0")
        m.append_cve(make_vuln("CVE-2022-5678"))
        self.assertIn("Has 1 CVEs", m.stringify)
        self.assertNotIn("fixed in build", m.stringify)

    def test_csvify_counts_unfixed_and_marks_entries(self):
        parts = self.m.csvify.split(",")
        self.assertEqual(parts[3], "1")  # CVE count column
        self.assertIn("CVE-2021-1234 (fixed in build)", self.m.csvify)

    def test_unfixed_list_is_memoized(self):
        m = MatchResult("libacl", "2.3.2")
        m.append_cve(make_vuln("CVE-2024-0001"))
        m.append_cve(make_vuln("CVE-2024-0002"))
        m.fixed_cves = {"CVE-2024-0001": "note"}
        first = m.unfixed_cve_list
        self.assertIs(first, m.unfixed_cve_list)
        self.assertEqual([v.cve_number for v in first], ["CVE-2024-0002"])

    def test_unfixed_cache_invalidates_on_append(self):
        # With fixed_cves set the filtered list is rebuilt, so a fresh object
        # after mutation proves invalidation. (Without fixed_cves the property
        # returns the live cve_list by design - zero copy - so identity there
        # carries no information.)
        m = MatchResult("libacl", "2.3.2")
        m.append_cve(make_vuln("CVE-2024-0001"))
        m.append_cve(make_vuln("CVE-2024-0002"))
        m.fixed_cves = {"CVE-2024-0001": "note"}
        before = m.unfixed_cve_list
        self.assertEqual([v.cve_number for v in before], ["CVE-2024-0002"])
        m.append_cve(make_vuln("CVE-2024-0003"))
        after = m.unfixed_cve_list
        self.assertIsNot(before, after)
        self.assertEqual([v.cve_number for v in after], ["CVE-2024-0002", "CVE-2024-0003"])

    def test_unfixed_cache_invalidates_on_fixed_reassignment(self):
        m = MatchResult("libacl", "2.3.2")
        m.append_cve(make_vuln("CVE-2024-0001"))
        m.fixed_cves = {}
        before = m.unfixed_cve_list
        self.assertIs(before, m.cve_list)
        m.fixed_cves = {"CVE-2024-0001": "note"}
        after = m.unfixed_cve_list
        self.assertIsNot(before, after)
        self.assertEqual(after, [])

    def test_all_fixed_package_stays_visible_as_zero_unfixed(self):
        m = MatchResult("libacl", "2.3.2")
        m.append_cve(make_vuln("CVE-2021-1234"))
        m.fixed_cves = {"CVE-2021-1234": "note"}
        self.assertEqual(m.unfixed_cve_list, [])
        self.assertEqual(m.get_severity_info()["HIGH"], 0)
        self.assertIn("Has 0 CVEs (1 fixed in build)", m.stringify)
        self.assertNotIn("!", m.stringify.split(":")[0])


if __name__ == "__main__":
    unittest.main()
