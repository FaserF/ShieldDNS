#!/usr/bin/env python3
"""Build a standalone static GitHub Pages Demo bundle from admin/www/admin/ and testdata/fixtures/."""
from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WWW_ADMIN = ROOT / "admin" / "www" / "admin"
WWW_ROOT = ROOT / "admin" / "www"
FIXTURES = ROOT / "testdata" / "fixtures"

TEMPLATE_RE = re.compile(r'\{\{template\s+"([^"]+)"\s+\.\}\}')


def load_named_templates() -> dict[str, str]:
    """Load Go {{define "name"}}...{{end}} blocks from views and partials."""
    templates: dict[str, str] = {}
    define_re = re.compile(r'\{\{define\s+"([^"]+)"\}\}(.*?)\{\{end\}\}', re.DOTALL)
    for folder in (WWW_ADMIN / "views", WWW_ADMIN / "partials"):
        if not folder.exists():
            continue
        for html_file in folder.glob("*.html"):
            text = html_file.read_text(encoding="utf-8")
            matches = define_re.findall(text)
            if matches:
                for name, body in matches:
                    templates[name] = body.strip()
            else:
                templates[html_file.stem] = text.strip()
    return templates


def render_static_html(raw: str, templates: dict[str, str], version: str) -> str:
    """Expand Go html/template includes and CacheVersion placeholders for static hosting."""
    def replace_tpl(match: re.Match[str]) -> str:
        name = match.group(1)
        return templates.get(name, f"<!-- missing template: {name} -->")

    rendered = raw
    for _ in range(4):
        rendered = TEMPLATE_RE.sub(replace_tpl, rendered)
    rendered = rendered.replace("{{.CacheVersion}}", version)
    rendered = rendered.replace("{{.FullVersion}}", version)
    rendered = rendered.replace("{{.CoreDNSVersion}}", "1.12.0-demo")
    rendered = rendered.replace("{{.OSVersion}}", "3.21")
    rendered = rendered.replace("../logo.png", "logo.png")
    rendered = rendered.replace("../favicon.ico", "favicon.ico")
    rendered = rendered.replace("../vendor/", "vendor/")
    return rendered


def build_demo_bundle(out_dir: Path, version: str = "demo-v1") -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(WWW_ADMIN, out_dir, dirs_exist_ok=True)

    for asset in ("logo.png", "favicon.ico"):
        src = WWW_ROOT / asset
        if src.exists():
            shutil.copy2(src, out_dir / asset)

    vendor_src = WWW_ROOT / "vendor"
    if vendor_src.exists():
        shutil.copytree(vendor_src, out_dir / "vendor", dirs_exist_ok=True)

    templates = load_named_templates()
    index_path = out_dir / "index.html"
    index_path.write_text(
        render_static_html(index_path.read_text(encoding="utf-8"), templates, version),
        encoding="utf-8",
    )

    style_path = out_dir / "style.css"
    if style_path.exists():
        style_path.write_text(
            style_path.read_text(encoding="utf-8").replace("../vendor/", "vendor/"),
            encoding="utf-8",
        )

    sw_path = out_dir / "sw.js"
    sw_path.write_text(
        sw_path.read_text(encoding="utf-8")
        .replace("{{.CacheVersion}}", version)
        .replace("../vendor/", "vendor/"),
        encoding="utf-8",
    )

    demo_fixtures = out_dir / "demo" / "fixtures"
    demo_fixtures.mkdir(parents=True, exist_ok=True)
    for fx in FIXTURES.glob("*.json"):
        shutil.copy2(fx, demo_fixtures / fx.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="dist/pages")
    parser.add_argument("--version", default="demo-v1")
    args = parser.parse_args()
    build_demo_bundle(Path(args.out), args.version)
    print(f"Built static GitHub Pages demo bundle at {args.out}")
