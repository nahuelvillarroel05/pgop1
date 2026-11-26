"""Reference verification must enforce the original local projection contract at read time."""
from unittest import TestCase
from unittest.mock import patch
from pgopcore import context_local, context_references as refs, context_local_store as store

class ProjectionLimits(TestCase):
    def observe(self, value):
        import json
        raw = json.dumps({"a":value}).encode()
        pin = store.sha256_bytes(raw)
        selector = {"kind":"json_pointer","pointer":"/a"}
        _, text = context_local.project_fragment(raw, [], "a.json", selector)
        row = {"path":"a.json","sha256":pin,"identity":[1,"f"*32]}
        entry = {"source":row,"checked_at":"2026-01-01T00:00:00+00:00","selector":selector,
                 "projection_sha256":store.sha256_bytes(text.encode())}
        with patch.object(refs.search,"capture_file",return_value=(row,raw,[])):
            return refs.observe(None,entry,row["identity"])

    def test_structured_limits_in_actual_projection_bytes(self):
        self.assertEqual(self.observe("x")["state"],refs.VERIFIED)
        row = self.observe("á" * 4200)
        self.assertEqual(row["state"],refs.INSUFFICIENT)
        self.assertEqual(row["reason"],"FRAGMENT_LIMIT")
        self.assertNotIn("text",row)
