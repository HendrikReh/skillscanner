"""Checks with made-up crates. They need no Rust toolchain and no network."""

from pathlib import Path
import re
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import notices

MIT = """MIT License

Copyright (c) 2026 {}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software"""


class NoticesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.added = self.root / "added"
        self.added.mkdir()
        self.enterContext(patch("notices.ADDED", self.added))

    def crate(self, name, license, files, version="1.0.0"):
        folder = self.root / f"{name}-{version}"
        for file, text in {"Cargo.toml": "", **files}.items():
            (folder / file).parent.mkdir(parents=True, exist_ok=True)
            (folder / file).write_text(text)
        return {"name": name, "version": version, "license": license, "manifest_path": folder / "Cargo.toml"}

    def test_every_text_of_a_package_is_there_once(self):
        one = self.crate("one", "MIT OR Apache-2.0", {
            "LICENSE-MIT": MIT.format("One"), "NOTICE": "Thanks to Zero.", ".licenses/Old": "Old text",
            "src/table/LICENSE-UNICODE": "Table text", "src/license.rs": "code", "tests/LICENSE": "Test text",
        })
        # The same text with other line breaks.
        two = self.crate("two", "MIT", {"license.md": MIT.format("One").replace("person ", "person\n")})
        text = notices.notices([one, two])
        self.assertIn("\none 1.0.0: MIT OR Apache-2.0\ntwo 1.0.0: MIT\n", text)
        self.assertIn("\none 1.0.0 (LICENSE-MIT), two 1.0.0 (license.md)\n", text)
        self.assertEqual(text.count("Copyright (c) 2026 One"), 1)
        for part in ("Thanks to Zero.", "Old text", "Table text"):
            self.assertIn(part, text)
        for part in ("code", "Test text"):
            self.assertNotIn(f"\n{part}\n", text)

    def test_source_of_mozilla_crates_is_named(self):
        crate = self.crate("fox", "MPL-2.0", {"LICENSE": "Mozilla Public License Version 2.0"})
        self.assertIn("\nfox 1.0.0: https://crates.io/crates/fox/1.0.0\n", notices.notices([crate]))

    def test_a_missing_text_has_to_be_added(self):
        crates = [self.crate("bare", "MIT", {}), self.crate("half", "MIT AND ISC", {"LICENSE": MIT.format("Half")}),
                  self.crate("none", None, {"LICENSE": MIT.format("None")})]
        with self.assertRaisesRegex(ValueError, r"bare 1.0.0 \(MIT\), half 1.0.0 .*, none 1.0.0"):
            notices.notices(crates)
        file = self.added / "bare.txt"
        file.write_text("Crates: bar*\nFrom: https://example.com\n\n" + MIT.format("Bare"))
        text = notices.notices(crates[:1])
        self.assertIn("\nbare 1.0.0 (tools/licenses/bare.txt)\n", text)
        self.assertIn("Copyright (c) 2026 Bare", text)
        self.assertNotIn("example.com", text)
        file.write_text("Crates: bare gone\nFrom: https://example.com\n\n" + MIT.format("Bare"))
        with self.assertRaisesRegex(ValueError, "names gone"):
            notices.notices(crates[:1])

    def test_license_expressions(self):
        texts = [MIT.format("One"), "UNICODE LICENSE\n  V3"]
        for expression, covered in {
            "MIT": True, "Apache-2.0": False, "Apache-2.0/MIT": True, "MIT AND Unicode-3.0": True,
            "(MIT OR Apache-2.0) AND Unicode-3.0": True, "MIT AND (ISC OR Apache-2.0 WITH LLVM-exception)": False,
        }.items():
            self.assertEqual(notices.is_covered(expression, texts), covered, expression)
        with self.assertRaisesRegex(ValueError, "GPL-3.0-only"):
            notices.is_covered("GPL-3.0-only", texts)
        with self.assertRaisesRegex(ValueError, "cannot read"):
            notices.is_covered("MIT; MIT", texts)

    def test_a_changed_lockfile_fails_the_check(self):
        old = [self.crate("one", "MIT", {"LICENSE": MIT.format("One")})]
        rust = notices.rule(notices.RUST) + "\nFrom rustc 1.0.0\n\n" + MIT.format("Rust")
        current = notices.notices(old) + rust
        notices.check(old, current)
        # Every machine can have another toolchain.
        notices.check(old, current.replace("1.0.0\n\n", "2.0.0\n\n"))
        newer = [self.crate("one", "MIT", {"LICENSE": MIT.format("One")}, "1.0.1")]
        more = [*old, self.crate("two", "MIT", {"LICENSE": MIT.format("Two")})]
        without_rust, without_its_texts = notices.notices(old), notices.notices(old) + rust.split("MIT")[0]
        for crates, text in ((newer, current), (more, current), ([], current), (old, without_rust),
                             (old, without_its_texts)):
            with self.assertRaisesRegex(ValueError, "does not match"):
                notices.check(crates, text)

    def test_the_file_names_only_locked_crates(self):
        """A quick check without a toolchain. CI also runs `notices.py check`, which finds everything."""
        text = (notices.ROOT / notices.FILE).read_text(encoding="utf-8")
        listed = text.split(notices.rule("Crates and their licenses"), 1)[1].split("\n====", 1)[0]
        named = set(re.findall(r"^(\S+) (\S+): ", listed, re.M))
        locks = [tomllib.loads((notices.ROOT / file).read_text()) for file in ("Cargo.lock", "app/Cargo.lock")]
        locked = {(package["name"], package["version"]) for lock in locks for package in lock["package"]}
        self.assertGreater(len(named), 300)
        self.assertEqual(named - locked, set())
