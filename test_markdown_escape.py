import unittest

import event_fuse


class MarkdownEscapeTest(unittest.TestCase):
    def test_a_name_stays_plain_text(self):
        table = event_fuse.markdown_table(["User"], [["![x](https://example.invalid/p) <img> `a` b|c"]])
        self.assertIn(r"!\[x\](https://example.invalid/p) \<img> \`a\` b\|c", table)


if __name__ == "__main__":
    unittest.main()
