# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""Match table enumeration cap (icsbom#23, libs side).

Human-facing tables cap the CVEs enumerated per package cell and summarize the
remainder, because rendering millions of cells explodes memory long before a file
is written. Counts, severity columns, and totals always report true numbers;
machine-readable outputs carry the complete lists.
"""

import io
import re
import unittest
from pathlib import Path

from rich.console import Console

from ics_sbom_libs.cve_match.cvematcher import CveMatcher
from ics_sbom_libs.cve_match.matchresult import MatchResult
from ics_sbom_libs.common.vulnerability import Vulnerability


def make_vuln(number, severity="HIGH"):
    v = Vulnerability()
    v.cve_number = number
    v.severity = severity
    return v


def render(matcher, **kwargs):
    console = Console(file=io.StringIO(), width=500)
    console.print(matcher.create_match_table(**kwargs))
    return re.sub(r"\s+", " ", console.file.getvalue())


class MatchTableCapTestCase(unittest.TestCase):
    def setUp(self):
        self.matcher = CveMatcher(Path("/nonexistent.db"))
        result = MatchResult("alpha", "1.0")
        # Sort order is severity (CRITICAL..NONE) then cve_number, so with three HIGH
        # and two MEDIUM the sorted head is: 0000, 0002, 0003 (HIGH), 0001, 0004.
        result.append_cve(make_vuln("CVE-2024-0000", "HIGH"))
        result.append_cve(make_vuln("CVE-2024-0001", "MEDIUM"))
        result.append_cve(make_vuln("CVE-2024-0002", "HIGH"))
        result.append_cve(make_vuln("CVE-2024-0003", "HIGH"))
        result.append_cve(make_vuln("CVE-2024-0004", "MEDIUM"))
        self.matcher.result_list = [result]

    def test_small_result_fits_under_default_cap(self):
        out = render(self.matcher)
        for number in ("CVE-2024-0000", "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004"):
            self.assertIn(number, out)
        self.assertNotIn("…and", out)

    def test_cap_truncates_and_summarizes_remainder(self):
        out = render(self.matcher, max_cves_per_package=2)
        # Sorted head: the two HIGH CVEs.
        self.assertIn("CVE-2024-0000", out)
        self.assertIn("CVE-2024-0002", out)
        for hidden in ("CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0004"):
            self.assertNotIn(hidden, out)
        # Remainder: HIGH 0003, MEDIUM 0001+0004 -> breakdown in NONE..CRITICAL order.
        self.assertIn("…and 3 more (MEDIUM: 2, HIGH: 1)", out)

    def test_none_disables_the_cap(self):
        out = render(self.matcher, max_cves_per_package=None)
        self.assertIn("CVE-2024-0004", out)
        self.assertNotIn("…and", out)

    def test_counts_are_true_numbers_despite_cap(self):
        out = render(self.matcher, max_cves_per_package=2)
        # CVE Count column and the Totals row still report all five (3 HIGH, 2 MEDIUM).
        self.assertRegex(out, r"alpha │ 1\.0 │ 5 │ 0 │ 0 │ 2 │ 3 │ 0")
        self.assertRegex(out, r"Totals │ │ 5 │ 0 │ 0 │ 2 │ 3 │ 0")

    def test_capped_output_matches_full_sort_equivalence_at_scale(self):
        # 30 mixed-severity CVEs, cap 10: the shown entries and the breakdown
        # must equal what a full sorted()[:10] / sorted()[10:] would produce
        # (icsbom#27 partial-sort path).
        result = MatchResult("bigpkg", "1.0")
        sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
        for i in range(30):
            result.append_cve(make_vuln(f"CVE-2024-{i:04d}", sevs[i % 5]))
        result.fixed_cves = {"CVE-2024-0029": "recipe note"}  # sorts last -> stays hidden
        self.matcher.result_list = [result]

        full = sorted(result.cve_list)
        shown, rest = full[:10], full[10:]
        out = render(self.matcher, max_cves_per_package=10)

        positions = [out.index(v.cve_number) for v in shown]
        self.assertEqual(positions, sorted(positions), "shown CVEs must appear in sort order")
        for hidden in rest:
            self.assertNotIn(hidden.cve_number, out)

        parts = []
        for severity in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
            count = sum(1 for v in rest if v.severity == severity)
            if count:
                parts.append(f"{severity}: {count}")
        fixed_rest = sum(1 for v in rest if v.cve_number in result.fixed_cves)
        if fixed_rest:
            parts.append(f"fixed in build: {fixed_rest}")
        self.assertIn(f"…and {len(rest)} more ({', '.join(parts)})", out)

    def test_fixed_markers_and_fixed_breakdown(self):
        result = MatchResult("beta", "1.0")
        for i in range(4):
            result.append_cve(make_vuln(f"CVE-2024-100{i}", "MEDIUM"))
        result.fixed_cves = {"CVE-2024-1000": "note", "CVE-2024-1003": "note"}
        self.matcher.result_list = [result]

        out = render(self.matcher, max_cves_per_package=2)
        # Enumerated fixed entry carries its marker; the hidden fixed one is counted
        # in the remainder breakdown. Unfixed count column = 2.
        self.assertIn("CVE-2024-1000 (fixed in build)", out)
        self.assertIn("…and 2 more (MEDIUM: 2, fixed in build: 1)", out)
        self.assertRegex(out, r"beta │ 1\.0 │ 2 │ 0 │ 0 │ 2 │ 0 │ 0")


if __name__ == "__main__":
    unittest.main()
