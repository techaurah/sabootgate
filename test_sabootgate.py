import unittest

from sabootgate import audit, roman_urdu_summary

GOOD = {
    "authorization_basis": "owner_permission",
    "binary_sha256": "a" * 64,
    "binary_source": "Client support bundle, received 2026-12-26",
    "scope": "Update-check functions only",
    "execute_binary": False,
    "network_egress": False,
    "secret_redaction": True,
    "retention_days": 30,
    "store_encrypted": True,
    "tool_version": "example-decompiler 1.2.3",
    "tool_release_signed": True,
    "share_decompiled_output": False,
    "owner": "TechAura security review",
}


def codes(manifest):
    return {item["code"] for item in audit(manifest)}


class SabootGateTests(unittest.TestCase):
    def test_complete_manifest_has_no_findings(self):
        self.assertEqual(audit(dict(GOOD)), [])

    def test_empty_manifest_flags_authorization_and_hash(self):
        found = codes({})
        self.assertIn("no-authorization-basis", found)
        self.assertIn("no-binary-hash", found)
        self.assertIn("no-secret-redaction", found)

    def test_public_download_is_not_permission(self):
        manifest = dict(GOOD, authorization_basis="public_download")
        self.assertIn("weak-authorization-basis", codes(manifest))

    def test_open_source_licence_is_a_strong_basis(self):
        manifest = dict(GOOD, authorization_basis="open_source_licence")
        self.assertNotIn("weak-authorization-basis", codes(manifest))

    def test_invalid_hash_format(self):
        manifest = dict(GOOD, binary_sha256="xyz")
        self.assertIn("invalid-binary-hash", codes(manifest))

    def test_executing_untrusted_binary_is_high(self):
        manifest = dict(GOOD, execute_binary=True)
        severities = {i["code"]: i["severity"] for i in audit(manifest)}
        self.assertEqual(severities["binary-execution-planned"], "high")

    def test_open_egress_without_allowlist(self):
        manifest = dict(GOOD, network_egress=True)
        self.assertIn("open-network-egress", codes(manifest))
        manifest["egress_allowlist"] = ["docs.example.com"]
        self.assertNotIn("open-network-egress", codes(manifest))

    def test_long_retention_flagged(self):
        manifest = dict(GOOD, retention_days=365)
        self.assertIn("long-retention", codes(manifest))

    def test_sharing_without_licence_check(self):
        manifest = dict(GOOD, share_decompiled_output=True)
        self.assertIn("sharing-without-licence-check", codes(manifest))

    def test_non_object_manifest(self):
        self.assertEqual(audit([])[0]["code"], "manifest-not-object")

    def test_roman_urdu_summary_mentions_evidence(self):
        self.assertIn("Saboot", roman_urdu_summary([]))
        self.assertIn("Rukain", roman_urdu_summary(audit({})))


if __name__ == "__main__":
    unittest.main()
