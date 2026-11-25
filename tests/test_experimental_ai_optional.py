"""Experimental AI remains dormant until explicitly enabled with an API key."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from core.engine import Engine


class ExperimentalAIOptionalTests(unittest.TestCase):
    def test_fresh_engine_is_dormant_and_does_not_construct_gemini_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            genai = Mock()
            with patch("core.engine.genai", genai):
                engine = Engine(guards=Mock(), db_path=str(Path(tmp) / "cache.db"))
                self.assertFalse(engine.is_ready())
                self.assertEqual(engine.runtime_status()["ai_enabled"], False)
                self.assertEqual(engine.runtime_status()["gemini_api_key_set"], False)
                engine.enqueue("unfamiliar.example")
                self.assertEqual(list(engine._queue), [])
                genai.Client.assert_not_called()

    def test_enabling_without_key_keeps_engine_dormant(self):
        with tempfile.TemporaryDirectory() as tmp:
            genai = Mock()
            with patch("core.engine.genai", genai):
                engine = Engine(guards=Mock(), db_path=str(Path(tmp) / "cache.db"))
                self.assertFalse(engine.configure_runtime(enabled=True, api_key=""))
                self.assertFalse(engine.is_ready())
                self.assertIsNone(engine.client)
                genai.Client.assert_not_called()

    def test_gemini_client_is_created_only_after_explicit_enable_with_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            genai = Mock()
            genai.Client.return_value = object()
            with patch("core.engine.genai", genai):
                engine = Engine(guards=Mock(), db_path=str(Path(tmp) / "cache.db"))
                genai.Client.assert_not_called()
                self.assertTrue(engine.configure_runtime(api_key="test-key", enabled=True))
                genai.Client.assert_called_once_with(api_key="test-key")
                self.assertTrue(engine.is_ready())


if __name__ == "__main__":
    unittest.main()
