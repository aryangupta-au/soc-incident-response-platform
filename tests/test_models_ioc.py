import unittest

from soc_ir.errors import ValidationError
from soc_ir.ioc import defang, normalise_ioc, refang, validate_ioc_payload
from soc_ir.models import Severity, validate_incident_payload, validate_tags

BASE = {"title": "Suspicious sign-in from unusual location",
        "description": "Multiple failed sign-ins followed by a success.",
        "severity": "high", "category": "suspicious_login", "source": "siem",
        "reporter": "demo-analyst"}


class TestIncidentValidation(unittest.TestCase):
    def test_valid_payload_normalised(self):
        data = validate_incident_payload({**BASE, "tags": ["VPN", "vpn", "auth"]})
        self.assertEqual(data["severity"], Severity.HIGH)
        self.assertEqual(data["tags"], ["vpn", "auth"])

    def test_title_too_short(self):
        with self.assertRaises(ValidationError):
            validate_incident_payload({**BASE, "title": "bad"})

    def test_description_too_short(self):
        with self.assertRaises(ValidationError):
            validate_incident_payload({**BASE, "description": "short"})

    def test_unknown_severity(self):
        with self.assertRaises(ValidationError):
            validate_incident_payload({**BASE, "severity": "urgent"})

    def test_unknown_category(self):
        with self.assertRaises(ValidationError):
            validate_incident_payload({**BASE, "category": "aliens"})

    def test_unknown_source(self):
        with self.assertRaises(ValidationError):
            validate_incident_payload({**BASE, "source": "carrier-pigeon"})

    def test_defaults_applied(self):
        data = validate_incident_payload(
            {"title": "A valid incident title", "description": "A valid description here."})
        self.assertEqual(data["severity"], Severity.MEDIUM)
        self.assertEqual(data["category"], "other")
        self.assertIsNone(data["assignee"])

    def test_assets_deduplicated(self):
        data = validate_incident_payload(
            {**BASE, "affected_assets": ["WS-1", "WS-1", "WS-2"]})
        self.assertEqual(data["affected_assets"], ["WS-1", "WS-2"])

    def test_invalid_tag_rejected(self):
        with self.assertRaises(ValidationError):
            validate_tags(["not a tag!"])

    def test_priority_labels(self):
        self.assertEqual(Severity.CRITICAL.priority_label, "P1")
        self.assertEqual(Severity.LOW.priority_label, "P4")
        self.assertLess(Severity.CRITICAL.rank, Severity.LOW.rank)


class TestIOCValidation(unittest.TestCase):
    def test_ipv4_documentation_range(self):
        self.assertEqual(normalise_ioc("ipv4", "192.0.2.45"), "192.0.2.45")

    def test_ipv4_invalid(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("ipv4", "999.0.2.45")

    def test_domain_lowercased(self):
        self.assertEqual(normalise_ioc("domain", "Bad.Example.NET."),
                         "bad.example.net")

    def test_domain_invalid(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("domain", "not a domain")

    def test_url_normalised(self):
        self.assertEqual(normalise_ioc("url", "HTTPS://Bad.Example.net/login?x=1"),
                         "https://bad.example.net/login?x=1")

    def test_url_rejects_other_schemes(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("url", "ftp://example.net/file")

    def test_email_lowercased(self):
        self.assertEqual(normalise_ioc("email", "Sender@Example.COM"),
                         "sender@example.com")

    def test_email_invalid(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("email", "not-an-email")

    def test_hashes(self):
        self.assertEqual(normalise_ioc("md5", "A" * 32), "a" * 32)
        self.assertEqual(len(normalise_ioc("sha1", "b" * 40)), 40)
        self.assertEqual(len(normalise_ioc("sha256", "c" * 64)), 64)

    def test_hash_wrong_length(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("sha256", "abc123")

    def test_hash_non_hex(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("md5", "z" * 32)

    def test_filename_rejects_paths(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("filename", "../../etc/passwd")
        self.assertEqual(normalise_ioc("filename", "invoice.exe"), "invoice.exe")

    def test_unknown_type(self):
        with self.assertRaises(ValidationError):
            normalise_ioc("bitcoin", "abc")

    def test_defang_and_refang_round_trip(self):
        original = "https://bad.example.net/login"
        defanged = defang(original)
        self.assertIn("hxxps://", defanged)
        self.assertIn("[.]", defanged)
        self.assertEqual(refang(defanged), original)

    def test_defanged_input_is_refanged_on_store(self):
        self.assertEqual(normalise_ioc("domain", "bad[.]example[.]net"),
                         "bad.example.net")

    def test_ioc_payload_defaults_and_validation(self):
        data = validate_ioc_payload({"type": "ipv4", "value": "203.0.113.9"})
        self.assertEqual(data["verdict"], "unknown")
        self.assertEqual(data["confidence"], "medium")
        with self.assertRaises(ValidationError):
            validate_ioc_payload({"type": "ipv4", "value": "203.0.113.9",
                                  "verdict": "definitely-evil"})


if __name__ == "__main__":
    unittest.main()
