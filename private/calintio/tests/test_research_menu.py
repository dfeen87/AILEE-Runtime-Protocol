"""Pure option-mapping tests, no node, wallet or network."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from research_menu import OFFLINE_MENU, STREAMLINED_MENU, offline_choice, streamlined_stop

class Menus(unittest.TestCase):
    def test_numbers_equal_existing_words(self):
        for number, word in [("1","wallet"),("2","mine"),("3","tip"),("0","quit")]:
            self.assertEqual(offline_choice(number), word)
            self.assertEqual(offline_choice(word), word)
            self.assertIn(number+".", OFFLINE_MENU)
        self.assertEqual(offline_choice("sign"),"sign")
        self.assertEqual(offline_choice("broadcast"),"broadcast")
        self.assertEqual(offline_choice("9"),"9")
    def test_streamlined_stop_alias(self):
        for value in ("0","quit","exit",""):
            self.assertTrue(streamlined_stop(value))
        self.assertFalse(streamlined_stop("1"))
        self.assertIn("0.", STREAMLINED_MENU)

if __name__ == "__main__":
    unittest.main()
