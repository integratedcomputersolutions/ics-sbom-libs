# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2024 Ics inc.
# SPDX-FileContributor: Chris Rizzitello <crizzitello@ics.com>
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

from ics_sbom_libs.common.vulnerability import Vulnerability


class MatchResult:

    def __init__(self, name: str, version: str, cpes: list[str] = None):
        self.cve_list: list[Vulnerability] = []
        # CVE numbers the build already fixed (from the resolved recipe's sourceInfo),
        # mapped to a note explaining how they were resolved (ics-sbom-libs#35). These
        # CVEs stay in cve_list; counts and severity totals exclude them by default so
        # output layers can choose to hide or show them.
        self.fixed_cves: dict[str, str] = {}
        self.name = name
        self.version = version
        self.cpe_list: list[str] = cpes if cpes else []

    def append_cve(self, cve: Vulnerability):
        if cve not in self.cve_list:
            self.cve_list.append(cve)

    @property
    def unfixed_cve_list(self) -> list[Vulnerability]:
        """The CVEs not fixed in build - what counts and severity totals report.

        Memoized: the table, summary, stringify, csvify, and VEX paths each read
        it, and a package can carry thousands of CVEs, so the filtered list is
        rebuilt only when it would change. The cache key detects every mutation
        the pipeline performs: cve_list growth (append_cve or extend) changes
        the length, and fixed_cves is always reassigned (never mutated in
        place), which changes identity (icsbom#27).
        """
        cache = self.__dict__.get("_unfixed_cache")
        if cache is not None and cache[0] == len(self.cve_list) and cache[1] is self.fixed_cves:
            return cache[2]
        if not self.fixed_cves:
            unfixed = self.cve_list
        else:
            unfixed = [v for v in self.cve_list if v.cve_number not in self.fixed_cves]
        self.__dict__["_unfixed_cache"] = (len(self.cve_list), self.fixed_cves, unfixed)
        return unfixed

    def get_severity_info(self, include_fixed: bool = False):
        severity_counts = {"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for item in self.cve_list if include_fixed else self.unfixed_cve_list:
            severity_counts[item.severity] += 1

        return severity_counts

    @property
    def stringify(self):
        unfixed = self.unfixed_cve_list
        fixed_count = len(self.cve_list) - len(unfixed)
        line = f'{self.name} ({self.version})[{" ".join(self.cpe_list)}]: Has {len(unfixed)} CVEs'
        if fixed_count:
            line += f" ({fixed_count} fixed in build)"
        severity_info = self.get_severity_info()
        for severity in severity_info.keys():
            line += f" {severity}: {severity_info[severity]}"
        if not self.cve_list:
            line += "!"
        else:
            line += ": " + " ".join(
                f"{item.cve_number} (fixed in build)" if item.cve_number in self.fixed_cves else item.cve_number
                for item in self.cve_list
            )
        return line

    @property
    def csvify(self):
        unfixed = self.unfixed_cve_list
        out = f'{self.name},{self.version},{" ".join(self.cpe_list)},{len(unfixed)},'
        severity_info = self.get_severity_info()
        for severity in severity_info.keys():
            out += f"{severity_info[severity]},"
        if self.cve_list:
            out = out + " ".join(
                f"{item.cve_number} (fixed in build)" if item.cve_number in self.fixed_cves else item.cve_number
                for item in self.cve_list
            )
        return out

    def print_result(self):
        print(self.stringify)

    def __lt__(self, other):
        return self.name < other.name
