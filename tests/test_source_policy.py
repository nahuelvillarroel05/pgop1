import unittest
from pgopcore.runtime.candidate import acquisition_text_v1 as acquisition, selection_contract_v1 as policy
from pgopcore.source_paths import excluded_name

class SourcePolicy(unittest.TestCase):
    def test_policy_across_consumers(self):
        allowed = ["models.py","tokenizer.py","golden_test.py","src/model/train.py",
                   "tests/test_models.py","packages/core/app.py",".github/workflows/ci.md"]
        for path in allowed:
            with self.subTest(path=path):
                self.assertFalse(any(excluded_name(p) for p in path.split("/")))
                self.assertEqual(acquisition.path(path), "."+path.rsplit(".",1)[1])
        for path in ["config/.env.txt", "private_key.txt", ".git/config.json", "api-token.json",
                     ".ssh/id_rsa.txt", "build/a.py","GOLD20_answer_key.json","holdout/private.txt",
                     "teamHoldoutData/results.csv","finalgoldlabels.json","model_weights.json"]:
            with self.subTest(path=path):
                self.assertTrue(any(policy.name_reason(p) for p in path.split("/")))
                with self.assertRaisesRegex(ValueError,"SENSITIVE_PATH"):
                    acquisition.path(path)

