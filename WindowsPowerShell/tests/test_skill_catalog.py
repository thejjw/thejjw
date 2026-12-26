"""Offline checks for the installed skill package layout (requires PyYAML)."""

import re
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2] / "ai-skills"
SKILLS = sorted(path for path in ROOT.iterdir() if path.is_dir() and not path.name.startswith("."))
RESOURCE = re.compile(r"(?<![\w/-])(?:references|scripts|roles|harnesses|assets)/[\w./-]+\.(?:md|py|ps1|sh|json|yaml)\b")


class SkillCatalogTests(unittest.TestCase):
    """Validate each package independently of the installed copies."""

    def test_frontmatter(self):
        """Validate discovery names, descriptions and catalog entries."""
        index = (ROOT / "README.md").read_text(encoding="utf-8-sig")
        self.assertTrue(SKILLS)
        for skill in SKILLS:
            with self.subTest(skill=skill.name):
                source = (skill / "SKILL.md").read_text(encoding="utf-8-sig")
                self.assertTrue(source.startswith("---\n"))
                header, body = source[4:].split("\n---\n", 1)
                fields = yaml.safe_load(header)
                self.assertEqual(fields["name"], skill.name)
                self.assertRegex(skill.name, r"^[a-z0-9]+(-[a-z0-9]+)*$")
                self.assertLessEqual(len(skill.name), 64)
                self.assertIsInstance(fields["description"], str)
                self.assertTrue(0 < len(fields["description"].strip()) <= 1024)
                self.assertTrue(body.strip())
                self.assertIn(f"`{skill.name}`", index)

    def test_bundled_resources(self):
        """Check commands and links, including filename case on Windows."""
        for skill in SKILLS:
            files = {f.relative_to(skill).as_posix() for f in skill.rglob("*") if f.is_file()}
            for doc in skill.rglob("*.md"):
                with self.subTest(document=doc):
                    text = doc.read_text(encoding="utf-8-sig").replace("\\", "/")
                    for path in RESOURCE.findall(text):
                        self.assertIn(path, files)
                    # Links within references resolve relative to that document.
                    for link in re.findall(r"\]\(([^)#]+\.md)(?:#[^)]*)?\)", text):
                        if "://" not in link and "/" not in link:
                            self.assertIn((doc.parent / link).relative_to(skill).as_posix(), files)

    def test_script_syntax(self):
        """Compile Python helpers without importing them or writing bytecode."""
        for path in ROOT.glob("*/scripts/*.py"):
            with self.subTest(script=path):
                compile(path.read_bytes(), str(path), "exec")


if __name__ == "__main__":
    unittest.main()
