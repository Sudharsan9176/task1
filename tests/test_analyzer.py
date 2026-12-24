import os
import tempfile
import unittest

from analyzer import analyze_password, generate_suggestions
from app import app
from database import init_db, is_password_reused, save_password


class AnalyzerTests(unittest.TestCase):
    def test_empty_password(self):
        result = analyze_password("")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["strength"], "Empty")

    def test_common_password_penalized(self):
        result = analyze_password("password123")
        self.assertFalse(result["checks"]["not_common"])
        self.assertLessEqual(result["score"], 20)

    def test_sequence_and_repeats_detected(self):
        seq_result = analyze_password("Abcd1234!xyz")
        self.assertFalse(seq_result["checks"]["no_patterns"])

        rep_result = analyze_password("Aaaabbbb1111!")
        self.assertFalse(rep_result["checks"]["no_patterns"])

    def test_strong_password_scores_high(self):
        result = analyze_password("V9!kP#4mQx2$Lz8R")
        self.assertGreaterEqual(result["score"], 90)
        self.assertEqual(result["strength"], "Very Strong")
        self.assertTrue(all(result["checks"].values()))

    def test_suggestions_are_strong(self):
        suggestions = generate_suggestions()
        self.assertEqual(len(suggestions), 3)
        for item in suggestions:
            analysis = analyze_password(item["value"])
            self.assertGreaterEqual(analysis["score"], 80)


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        self.tmp.close()
        init_db(self.tmp.name)

    def tearDown(self):
        if os.path.exists(self.tmp.name):
            os.remove(self.tmp.name)

    def test_save_and_prevent_reuse(self):
        pw = "Timber-Falcon-94!"
        first = save_password(pw, "alice", self.tmp.name)
        self.assertTrue(first["saved"])
        self.assertTrue(is_password_reused(pw, "alice", self.tmp.name))
        self.assertFalse(is_password_reused(pw, "bob", self.tmp.name))

        second = save_password(pw, "alice", self.tmp.name)
        self.assertFalse(second["saved"])


class FlaskRoutesTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_index_and_analyze_endpoint(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)

        api_res = self.client.post("/api/analyze", json={"password": "123456", "username": "test"})
        self.assertEqual(api_res.status_code, 200)
        data = api_res.get_json()
        self.assertLessEqual(data["score"], 20)
        self.assertFalse(data["checks"]["not_common"])


if __name__ == "__main__":
    unittest.main()
