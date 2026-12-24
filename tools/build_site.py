#!/usr/bin/env python3
"""Assemble the website: `python3 tools/build_site.py OUTDIR`.

Copies site/ and the screenshots the pages show, fills in the placeholders and
checks the result. Standard library only.
"""

import datetime
import json
import os
import re
import shutil
import sys
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_URL = "https://arefmousakhani.github.io/proxywall/"
TEXT_FILES = (".html", ".xml", ".txt", ".css")


class Page(HTMLParser):
    """Collects the links, the ids and the JSON-LD blocks of one page."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()
        self.json_blocks = []
        self._json = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        self.links.extend(attrs[name] for name in ("href", "src") if attrs.get(name))
        content = attrs.get("content") or ""
        if tag == "meta" and content.startswith(BASE_URL):
            self.links.append(content)
        if tag == "script" and attrs.get("type") == "application/ld+json":
            self._json = []

    def handle_data(self, data):
        if self._json is not None:
            self._json.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._json is not None:
            self.json_blocks.append("".join(self._json))
            self._json = None


def version():
    with open(os.path.join(ROOT, "proxywall", "__init__.py"), encoding="utf-8") as handle:
        match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', handle.read(), re.MULTILINE)
    if not match:
        raise SystemExit("build_site: no __version__ in proxywall/__init__.py")
    return match.group(1)


def files_in(directory, endings):
    for folder, _, names in os.walk(directory):
        for name in names:
            if name.endswith(endings):
                yield os.path.join(folder, name)


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def local_target(outdir, page, link):
    """The file a link on *page* points to inside the site, or None for an outside link."""
    if link.startswith(BASE_URL):
        base, path = outdir, link[len(BASE_URL):]
    else:
        parts = urlsplit(link)
        if parts.scheme or parts.netloc:
            return None
        base, path = os.path.dirname(page), link
    path = unquote(urlsplit(path).path)
    if not path:
        return page if not link.startswith(BASE_URL) else os.path.join(outdir, "index.html")
    target = os.path.normpath(os.path.join(base, path))
    return os.path.join(target, "index.html") if os.path.isdir(target) else target


def build(outdir):
    outdir = os.path.abspath(outdir)
    shutil.copytree(os.path.join(ROOT, "site"), outdir, dirs_exist_ok=True)

    values = {"@VERSION@": version(), "@DATE@": datetime.datetime.now(datetime.timezone.utc).date().isoformat()}
    for path in files_in(outdir, TEXT_FILES):
        text = read(path)
        for placeholder, value in values.items():
            text = text.replace(placeholder, value)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    pages = {}
    for path in files_in(outdir, (".html",)):
        pages[path] = Page()
        pages[path].feed(read(path))
        pages[path].close()

    images = os.path.join(outdir, "img")
    for path, page in pages.items():
        for link in page.links:
            target = local_target(outdir, path, link)
            if target and os.path.dirname(target) == images:
                source = os.path.join(ROOT, "docs", "images", os.path.basename(target))
                if os.path.isfile(source):
                    os.makedirs(images, exist_ok=True)
                    shutil.copyfile(source, target)

    with open(os.path.join(outdir, ".nojekyll"), "w", encoding="utf-8"):
        pass

    problems = []
    for path in files_in(outdir, TEXT_FILES):
        for placeholder in sorted(set(re.findall(r"@[A-Z_]+@", read(path)))):
            problems.append(f"{os.path.relpath(path, outdir)}: placeholder {placeholder} left")
    for path, page in pages.items():
        name = os.path.relpath(path, outdir)
        for link in page.links:
            target = local_target(outdir, path, link)
            if target is None:
                continue
            fragment = urlsplit(link).fragment
            if not os.path.isfile(target):
                problems.append(f"{name}: missing {link}")
            elif fragment and target in pages and fragment not in pages[target].ids:
                problems.append(f"{name}: no element for {link}")
        for block in page.json_blocks:
            try:
                json.loads(block)
            except ValueError as error:
                problems.append(f"{name}: JSON-LD does not parse: {error}")
    return problems


def main(argv):
    if len(argv) != 2:
        print("usage: build_site.py OUTDIR", file=sys.stderr)
        return 2
    problems = build(argv[1])
    for problem in problems:
        print(f"build_site: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
