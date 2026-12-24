# SPDX-License-Identifier: LGPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>

"""Regression tests for tarball document selection and dedup (ics-sbom-libs#42).

Yocto SPDX exports ship the same document more than once: new-format exports
(multi-tune directories) keep byte-identical index copies under by-hash/, and
exports may contain stray duplicates. Selection must read each document at
most once, and index directories must never be treated as data.
"""

import argparse
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from ics_sbom_libs.sbom_import.parse_anything import FilteredParser

ACL_NS = "http://spdx.org/spdxdoc/recipe-libacl-aaa"
BZIP2_NS = "http://spdx.org/spdxdoc/recipe-libbzip2-bbb"
RT_NS = "http://spdx.org/spdxdoc/libacl-rt-ccc"
RUNTIME_NS = "http://spdx.org/spdxdoc/runtime-libacl-eee"


def spdx_doc(namespace, pkg_name=None, pkg_version="1.0", source_info=None, cpe=None):
    """Minimal SPDX 2.2 JSON document that the parser accepts. Omit pkg_name for a
    runtime-dependency style document (no packages)."""
    doc = {
        "SPDXID": "SPDXRef-DOCUMENT",
        "spdxVersion": "SPDX-2.2",
        "dataLicense": "CC0-1.0",
        "name": namespace.rsplit("/", 1)[-1],
        "documentNamespace": namespace,
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "relationships": [],
    }
    if pkg_name is None:
        return doc

    pkg = {
        "SPDXID": f"SPDXRef-Package-{pkg_name}",
        "name": pkg_name,
        "versionInfo": pkg_version,
        "downloadLocation": "NOASSERTION",
    }
    if source_info:
        pkg["sourceInfo"] = source_info
    if cpe:
        pkg["externalRefs"] = [{
            "referenceCategory": "SECURITY",
            "referenceType": "http://spdx.org/rdf/references/cpe23Type",
            "referenceLocator": cpe,
        }]
    doc["packages"] = [pkg]
    doc["relationships"] = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": pkg["SPDXID"]}
    ]
    return doc


ACL_RECIPE = spdx_doc(
    ACL_NS, "libacl", source_info="CVEs fixed: CVE-2021-1234", cpe="cpe:2.3:a:*:libacl:1.0:*:*:*:*:*:*:*"
)
BZIP2_RECIPE = spdx_doc(BZIP2_NS, "libbzip2", cpe="cpe:2.3:a:*:libbzip2:1.0:*:*:*:*:*:*:*")
ACL_RT = spdx_doc(RT_NS, "libacl-rt")
RUNTIME_DEPS = spdx_doc(RUNTIME_NS)

# Old-format export: one copy of every document under spdx/<machine>/, with by-namespace
# symlinks (inert: their names contain no ".spdx").
OLD_LAYOUT = [
    ("spdx/raspberrypi4-64", "dir", None),
    ("spdx/raspberrypi4-64/recipes", "dir", None),
    ("spdx/raspberrypi4-64/recipes/recipe-libacl.spdx.json", "file", ACL_RECIPE),
    ("spdx/raspberrypi4-64/recipes/recipe-libbzip2.spdx.json", "file", BZIP2_RECIPE),
    ("spdx/raspberrypi4-64/packages", "dir", None),
    ("spdx/raspberrypi4-64/packages/libacl-rt.spdx.json", "file", ACL_RT),
    ("spdx/raspberrypi4-64/runtime", "dir", None),
    ("spdx/raspberrypi4-64/runtime/runtime-libacl.spdx.json", "file", RUNTIME_DEPS),
    ("spdx/raspberrypi4-64/by-namespace", "dir", None),
    (
        "spdx/raspberrypi4-64/by-namespace/http:__spdx.org_spdxdoc_recipe-libacl-aaa",
        "symlink",
        "../recipes/recipe-libacl.spdx.json",
    ),
]

# New-format export: per-tune directories plus a by-hash index copy of the acl recipe
# (same namespace), a by-namespace symlink, and a stray duplicate of the acl recipe on
# a non-index path.
NEW_LAYOUT = [
    ("x86_64", "dir", None),
    ("x86_64/recipes", "dir", None),
    ("x86_64/recipes/recipe-libacl.spdx.json", "file", ACL_RECIPE),
    ("x86_64/recipes/recipe-libbzip2.spdx.json", "file", BZIP2_RECIPE),
    ("x86_64/packages", "dir", None),
    ("x86_64/packages/libacl-rt.spdx.json", "file", ACL_RT),
    ("by-hash/x86_64/sstate:acl:x86_64-linux:2.3.2:r0:x86_64:12", "dir", None),
    ("by-hash/x86_64/sstate:acl:x86_64-linux:2.3.2:r0:x86_64:12/recipe-libacl.spdx.json", "file", ACL_RECIPE),
    ("by-namespace/x86_64", "dir", None),
    (
        "by-namespace/x86_64/http:__spdx.org_spdxdoc_recipe-libacl-aaa",
        "symlink",
        "../../x86_64/recipes/recipe-libacl.spdx.json",
    ),
    ("stray", "dir", None),
    ("stray/recipe-libacl.spdx.json", "file", ACL_RECIPE),
]


def build_tar(path, entries):
    with tarfile.open(path, "w:gz") as tf:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                data = json.dumps(payload).encode()
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tf.addfile(info)
            else:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)


class TarSelectionTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def make_tar(self, name, entries):
        path = self.root / name
        build_tar(path, entries)
        return path

    def parse(self, path, tar_dir_pattern=None):
        # Goes through process_args so "-t recipes" exercises the same CLI conversion
        # (regex mode) the real command line uses.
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
    def pkg_names(doc):
        return sorted(p.name for p in doc.packages)

    def test_old_layout_recipes(self):
        tar = self.make_tar("old-recipes.tar.gz", OLD_LAYOUT)
        doc = self.parse(tar, "recipes")
        self.assertEqual(self.pkg_names(doc), ["libacl", "libbzip2"])
        libacl = next(p for p in doc.packages if p.name == "libacl")
        self.assertEqual(libacl.source_info, "CVEs fixed: CVE-2021-1234")

    def test_old_layout_packages(self):
        tar = self.make_tar("old-packages.tar.gz", OLD_LAYOUT)
        doc = self.parse(tar, "packages")
        self.assertEqual(self.pkg_names(doc), ["libacl-rt"])

    def test_old_layout_default_mode(self):
        tar = self.make_tar("old-default.tar.gz", OLD_LAYOUT)
        doc = self.parse(tar, None)
        # Recipe docs and the runtime package doc contribute; the runtime-dependency
        # doc (no packages) and by-namespace symlinks add nothing.
        self.assertEqual(self.pkg_names(doc), ["libacl", "libacl-rt", "libbzip2"])

    def test_new_layout_recipes_not_duplicated(self):
        tar = self.make_tar("new-recipes.tar.gz", NEW_LAYOUT)
        doc = self.parse(tar, "recipes")
        # The by-hash copy is skipped, the duplicated regex fragment selects the stray
        # copy only once, and the stray duplicate is dropped by namespace dedup.
        self.assertEqual(self.pkg_names(doc), ["libacl", "libbzip2"])

    def test_new_layout_packages(self):
        tar = self.make_tar("new-packages.tar.gz", NEW_LAYOUT)
        doc = self.parse(tar, "packages")
        self.assertEqual(self.pkg_names(doc), ["libacl-rt"])

    def test_new_layout_default_mode_skips_indexes(self):
        tar = self.make_tar("new-default.tar.gz", NEW_LAYOUT)
        doc = self.parse(tar, None)
        self.assertEqual(self.pkg_names(doc), ["libacl", "libacl-rt", "libbzip2"])


if __name__ == "__main__":
    unittest.main()
