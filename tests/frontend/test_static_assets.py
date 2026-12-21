import re
import unittest
from html.parser import HTMLParser

import _support  # noqa: F401

from frontend import config

STATIC = config.STATIC_DIR
FILES = [p for p in STATIC.rglob("*") if p.is_file()]


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.inline_scripts, self.inline_styles, self.style_attrs, self.tags = [], 0, 0, 0, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        for key in ("href", "src"):
            if a.get(key):
                self.refs.append(a[key])
        if tag == "script" and not a.get("src"):
            self.inline_scripts += 1
        if tag == "style":
            self.inline_styles += 1
        if "style" in a:
            self.style_attrs += 1


class StaticAssetTests(unittest.TestCase):
    def test_index_references_exist_and_are_local(self):
        parser = _Refs()
        parser.feed(config.INDEX_FILE.read_text(encoding="utf-8"))
        self.assertTrue(parser.refs)
        for ref in parser.refs:
            self.assertTrue(ref.startswith("/static/"), ref)
            self.assertTrue((STATIC / ref[len("/static/"):]).is_file(), ref)
        self.assertEqual((parser.inline_scripts, parser.inline_styles, parser.style_attrs), (0, 0, 0))

    def test_index_semantics(self):
        parser = _Refs()
        parser.feed(config.INDEX_FILE.read_text(encoding="utf-8"))
        html = next(a for t, a in parser.tags if t == "html")
        self.assertEqual(html.get("lang"), "en")
        self.assertTrue(any(t == "meta" and a.get("name") == "viewport" for t, a in parser.tags))
        self.assertTrue(any(t == "script" and a.get("type") == "module" for t, a in parser.tags))

    def test_js_imports_resolve(self):
        pattern = re.compile(r'from\s+"(\.[^"]+)"')
        for path in (STATIC / "js").glob("*.js"):
            for spec in pattern.findall(path.read_text(encoding="utf-8")):
                self.assertTrue((path.parent / spec).resolve().is_file(), f"{path.name} -> {spec}")

    def test_imported_names_are_exported(self):
        import_re = re.compile(r'import\s*\{([^}]+)\}\s*from\s*"(\.[^"]+)"')
        for path in (STATIC / "js").glob("*.js"):
            for names, spec in import_re.findall(path.read_text(encoding="utf-8")):
                target = (path.parent / spec).read_text(encoding="utf-8")
                for name in (n.strip() for n in names.split(",") if n.strip()):
                    self.assertRegex(target, rf"export\s+(?:async\s+)?(?:function|const|let)\s+{name}\b", f"{path.name}: {name} from {spec}")

    def test_no_external_urls(self):
        for path in FILES:
            text = path.read_text(encoding="utf-8")
            text = text.replace("http://www.w3.org/2000/svg", "")
            self.assertNotRegex(text, r"https?://", path.name)
            self.assertNotRegex(text, r"@import|url\(\s*['\"]?//", path.name)

    def test_no_unsafe_dom_or_dynamic_code(self):
        banned = r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|setAttribute\(\s*[\"']style"
        for path in (STATIC / "js").glob("*.js"):
            self.assertNotRegex(path.read_text(encoding="utf-8"), banned, path.name)

    def test_no_nonfunctional_markers(self):
        for path in FILES:
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"TODO|FIXME|lorem ipsum", path.name)

    def test_design_system_features_present(self):
        css = "".join((STATIC / "css" / n).read_text(encoding="utf-8") for n in ("tokens.css", "base.css", "components.css", "layout.css"))
        for needle in ('data-theme="dark"', "prefers-reduced-motion", ":focus-visible", "@media (max-width: 900px)", ".skip-link", ".dialog", ".pagination", ".progress", ".badge", ".skeleton", ".tip__bubble"):
            self.assertIn(needle, css)


if __name__ == "__main__":
    unittest.main()
