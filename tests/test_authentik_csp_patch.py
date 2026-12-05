from __future__ import annotations

import ast
import base64
import hashlib
import importlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from html.parser import HTMLParser
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/authentik-csp"
PATCH = ROOT / "authentik/patches/authentik-csp.patch"


class NonceParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inline = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "style" or (tag == "script" and "src" not in attributes):
            self.inline.append(attributes.get("nonce"))


class AuthentikCspPatchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tree = pathlib.Path(temporary.name)
        shutil.copytree(FIXTURES, self.tree, dirs_exist_ok=True)
        for source in self.tree.rglob("*.txt"):
            source.rename(source.with_suffix(""))
        if PATCH.exists():
            subprocess.run(
                [
                    "git",
                    "apply",
                    *[
                        f"--include={source.relative_to(self.tree)}"
                        for source in self.tree.rglob("*")
                        if source.is_file()
                    ],
                    str(PATCH),
                ],
                cwd=self.tree,
                check=True,
                capture_output=True,
            )
        self.settings_source = (self.tree / "authentik/root/settings.py").read_text()
        self.settings_tree = ast.parse(self.settings_source)

    def assignment(self, name) -> ast.expr:
        value = next(
            (
                node.value
                for node in self.settings_tree.body
                if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
            ),
            None,
        )
        assert value is not None, f"Authentik settings have no {name} assignment"
        return value

    def policy(self):
        namespace = {
            "SELF": "'self'",
            "NONE": "'none'",
            "NONCE": object(),
            "UNSAFE_INLINE": "'unsafe-inline'",
            "SAML_IDP_FORM_ACTION_DOMAINS": (),
        }
        return eval(
            compile(ast.Expression(self.assignment("CONTENT_SECURITY_POLICY")), "authentik-csp-policy", "eval"),
            namespace,
        )["DIRECTIVES"]

    def test_hunks_are_ordered_so_gnu_patch_can_apply_the_series(self):
        """Nix applies these patches with GNU patch, which rejects out-of-order hunks.

        ``git apply`` tolerates them, so only the tool used by the build catches
        a reversed hunk block.
        """
        current_file = None
        previous_old_start = 0
        for line in PATCH.read_text(encoding="utf-8").splitlines():
            if line.startswith("+++ b/"):
                current_file = line[len("+++ b/") :]
                previous_old_start = 0
                continue
            if not line.startswith("@@"):
                continue
            match = re.match(r"@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@", line)
            self.assertIsNotNone(match, f"unparsable hunk header in {current_file}: {line}")
            assert match is not None
            old_start = int(match.group(1))
            self.assertGreaterEqual(
                old_start,
                previous_old_start,
                f"hunks in {current_file} are not in ascending source order",
            )
            previous_old_start = old_start

    def test_saml_form_action_origins_are_validated_from_the_environment(self) -> None:
        tree = ast.parse(self.settings_source)
        function = next(
            node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_saml_form_action_domains"
        )
        source = ast.get_source_segment(self.settings_source, function)
        assert source is not None
        module_path = self.tree / "saml_form_action_probe.py"
        module_path.write_text(
            "import os\nfrom urllib.parse import urlsplit\n\n" + source + "\n",
            encoding="utf-8",
        )
        spec = importlib.util.spec_from_file_location("saml_form_action_probe", module_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.dict(
            os.environ,
            {
                "AUTHENTIK_SAML_IDP_FORM_ACTION_DOMAINS": (
                    "https://idp.example.org, https://idp.example.org/, "
                    "https://login.example.net:8443, http://insecure.example.org, "
                    "https://path.example.org/sso, https://user:pw@evil.example.org, "
                    "https://idp.example.org?query=1, not-a-url, "
                )
            },
            clear=False,
        ):
            origins = module._saml_form_action_domains()
        self.assertEqual(
            ("https://idp.example.org", "https://login.example.net:8443"),
            origins,
        )
        # An absent or empty variable keeps only 'self' as the form target.
        with mock.patch.dict(os.environ, {"AUTHENTIK_SAML_IDP_FORM_ACTION_DOMAINS": ""}, clear=False):
            self.assertEqual((), module._saml_form_action_domains())
        self.assertIn("form-action", self.settings_source)
        self.assertIn("*SAML_IDP_FORM_ACTION_DOMAINS", self.settings_source)

    def test_nonce_middleware_preserves_csrf_session_and_uploaded_file_policies(self):
        middleware = ast.literal_eval(self.assignment("MIDDLEWARE"))
        self.assertIn("csp.middleware.CSPMiddleware", middleware)
        self.assertIn("authentik.root.middleware.CsrfViewMiddleware", middleware)
        self.assertIn("authentik.stages.user_login.middleware.BoundSessionMiddleware", middleware)
        policy = self.assignment("CONTENT_SECURITY_POLICY")
        self.assertIsNotNone(policy, "Authentik does not enforce a nonce CSP")
        policy_source = ast.unparse(policy)
        directives = self.policy()
        self.assertEqual(directives["style-src-attr"], ["'none'"])
        for sources in directives.values():
            self.assertNotIn("'unsafe-inline'", sources)
            self.assertNotIn("'unsafe-eval'", sources)
            self.assertNotIn("'unsafe-hashes'", sources)
        self.assertNotIn("https:", policy_source)
        self.assertIn("NONCE", policy_source)
        self.assertNotIn("EXCLUDE_URL_PREFIXES", policy_source)
        packages = (ROOT / "modules/nas/internal/account-tools.nix").read_text()
        self.assertIn("authentikPackage = pkgs.authentik;", packages)
        self.assertNotIn("django-csp", packages)
        proxy = (ROOT / "modules/nas/config/reverse-proxy.nix").read_text()
        self.assertNotIn("header_down Content-Security-Policy", proxy)

    def test_every_server_authentication_template_nonces_its_inline_script_and_style(self):
        templates = [source for source in self.tree.rglob("*.html") if "/email/" not in str(source)]
        self.assertGreater(len(templates), 8)
        for source in templates:
            for tag in re.findall(r"<(?:script|style)\b[^>]*>", source.read_text()):
                if "src=" not in tag:
                    self.assertIn('nonce="{{ request.csp_nonce }}"', tag, f"untrusted inline tag: {source}: {tag}")
        skeleton = (self.tree / "authentik/core/templates/base/skeleton.html").read_text()
        self.assertIn("window.litNonce", skeleton)
        self.assertLess(skeleton.index("window.litNonce"), skeleton.index("{% block head_before %}"))

    def test_frontend_preserves_dynamic_styles_without_inline_attributes(self):
        sources = list(self.tree.rglob("*.ts"))
        self.assertEqual(len(sources), 5)
        for source in sources:
            text = source.read_text()
            # styleMap requires an attribute part; the build loader repairs its
            # initial update so even the first render uses CSSOM property writes.
            self.assertNotIn('style="', text, str(source))
            self.assertNotIn('setAttribute("style"', text, str(source))
            for line in text.splitlines():
                if "styleMap" in line and "lit/directives/style-map.js" not in line:
                    self.assertIn("style=${styleMap(", line, f"unsafe styleMap binding: {source}: {line}")
                    self.assertNotIn(
                        ".style=${styleMap(", line, f"styleMap requires an attribute part: {source}: {line}"
                    )
            if "styleMap(" in text:
                self.assertIn('from "lit/directives/style-map.js"', text, f"styleMap used without its import: {source}")
            for tag in re.findall(r"<style\b[^>]*>", text):
                self.assertIn("nonce=${window.litNonce}", tag)
        skeleton = (self.tree / "authentik/core/templates/base/skeleton.html").read_text()
        self.assertIn("window.litNonce", skeleton)
        self.assertLess(skeleton.index("window.litNonce"), skeleton.index("{% block head_before %}"))
        progress = (self.tree / "web/src/elements/ak-progress-bar.ts").read_text()
        self.assertIn("style=${styleMap(", progress)
        self.assertIn("Math.min(this.value, 100)", progress)
        self.assertIn("aria-valuenow", progress)
        grid = (self.tree / "web/src/user/LibraryPage/ApplicationList.ts").read_text()
        self.assertIn("--app-list-column-count", grid)
        self.assertIn("columnCount", grid)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js for the pinned Web Components fixture")
    def test_style_hash_trusts_only_the_exact_pinned_polyfill_stylesheet(self):
        source = (self.tree / "webcomponents/unresolved.js").read_text()
        result = subprocess.run(
            ["node", "--input-type=module"],
            input=(
                "let inserted; globalThis.document = {createElement: () => ({}), "
                "querySelector: () => ({insertBefore: style => inserted = style})};\n"
                + source
                + "\nconsole.log(JSON.stringify(inserted.textContent));\n"
            ),
            text=True,
            capture_output=True,
            check=True,
        )
        stylesheet = json.loads(result.stdout)
        digest = base64.b64encode(hashlib.sha256(stylesheet.encode()).digest()).decode()
        policy_source = ast.unparse(self.assignment("CONTENT_SECURITY_POLICY"))
        self.assertIn(f"sha256-{digest}", policy_source)
        modified_digest = base64.b64encode(hashlib.sha256((stylesheet + "*").encode()).digest()).decode()
        self.assertNotIn(f"sha256-{modified_digest}", policy_source)
        self.assertEqual(self.policy()["style-src-attr"], ["'none'"])
        self.assertIn("'style-src': [SELF, NONCE,", policy_source)

    def test_pinned_lit_fixture_integrity(self):
        manifest = json.loads((FIXTURES / "lit-html.json").read_text())
        self.assertEqual(manifest["authentikRevision"], "e1c90f3fae9d86d6a7a4f36018dafa9a1554f670")
        self.assertEqual(manifest["package"]["version"], "3.3.2")
        for name, digest in manifest["files"].items():
            self.assertEqual(
                hashlib.sha256((FIXTURES / "lit-html" / f"{name}.txt").read_bytes()).hexdigest(), digest, name
            )

    @unittest.skipUnless(shutil.which("node"), "requires Node.js for the pinned Lit build fixture")
    def test_build_loader_repairs_first_style_map_update_and_refuses_dependency_drift(self):
        probe = r"""
            import assert from 'node:assert/strict';
            import {readFileSync, writeFileSync} from 'node:fs';
            import path from 'node:path';
            import {pathToFileURL} from 'node:url';
            const {createAuthentikCspFixture} = await import(pathToFileURL(process.argv[2]).href);
            const fixture = await createAuthentikCspFixture();
            try {
                const loads = [];
                fixture.styleLoaderPlugin().setup({initialOptions: {}, onDispose() {}, onResolve() {},
                    onLoad(options, callback) {loads.push({options, callback});}});
                const loader = loads.find(({options}) => !options.namespace && options.filter.test(
                    '/node_modules/lit-html/directives/style-map.js'));
                assert.ok(loader, 'No CSP-safe Lit dependency loader registered');
                assert.equal(loader.options.filter.test('/owned/directives/style-map.js'), false);
                assert.equal(loader.options.filter.test('/node_modules/@patternfly/elements/pf-tooltip/pf-tooltip.js'), false);
                assert.equal(loader.options.filter.test('/node_modules/lit-html/development/directives/style-map.js'), true);
                const sourcePath = path.join(fixture.lit, 'directives/style-map.js');
                const original = readFileSync(sourcePath, 'utf8');
                const result = await loader.callback({path: sourcePath});
                assert.equal(result.loader, 'js');
                assert.equal(result.resolveDir, path.dirname(sourcePath));
                assert.deepEqual(result.watchFiles, [sourcePath]);
                const initial = 'return this.ft=new Set(Object.keys(r)),this.render(r);';
                assert.equal(result.contents, original.replace(initial, 'this.ft=new Set;'));
                for (const drift of [original + '\n', original.replace(initial, ''), original + initial]) {
                    writeFileSync(sourcePath, drift);
                    await assert.rejects(() => loader.callback({path: sourcePath}), /Unsupported Lit styleMap/);
                }
            } finally {
                await fixture.dispose();
            }
        """
        result = subprocess.run(
            ["node", "--input-type=module", "-", str(ROOT / "tests/lib/authentik-csp-fixture.mjs")],
            input=probe,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(importlib.util.find_spec("csp"), "requires the Nix test shell's django-csp")
    def test_real_middleware_renders_unique_nonces_and_preserves_stricter_response_csp(self):
        django = importlib.import_module("django")
        settings = importlib.import_module("django.conf").settings
        if not settings.configured:
            settings.configure(
                SECRET_KEY="owned-csp-fixture", USE_I18N=False, INSTALLED_APPS=[], STATIC_URL="/identity/static/"
            )
            django.setup()
        constants = importlib.import_module("csp.constants")
        namespace = {name: getattr(constants, name) for name in ("SELF", "NONE", "NONCE", "UNSAFE_INLINE")}
        namespace["SAML_IDP_FORM_ACTION_DOMAINS"] = ()
        policy = self.assignment("CONTENT_SECURITY_POLICY")
        self.assertIsNotNone(policy, "Authentik does not enforce a nonce CSP")
        directives = eval(compile(ast.Expression(policy), "authentik-csp-policy", "eval"), namespace)
        self.assertEqual(directives["DIRECTIVES"]["style-src-attr"], [constants.NONE])
        for sources in directives["DIRECTIVES"].values():
            self.assertNotIn(constants.UNSAFE_INLINE, sources)
        middleware_class = importlib.import_module("csp.middleware").CSPMiddleware
        request_factory = importlib.import_module("django.test").RequestFactory()
        override_settings = importlib.import_module("django.test").override_settings
        http_response = importlib.import_module("django.http").HttpResponse
        templates = {
            source.relative_to(source.parents[1]).as_posix(): source.read_text()
            for source in self.tree.rglob("*.html")
            if source.parent.name in ("base", "login", "if")
        }
        template_module = importlib.import_module("django.template")
        tags = template_module.Library()
        tags.simple_tag(lambda path: "/identity/static/" + path.replace("%v", "2025.12.6"), name="versioned_script")
        engine = template_module.Engine(
            loaders=[("django.template.loaders.locmem.Loader", templates)],
            libraries={"i18n": "django.templatetags.i18n", "static": "django.templatetags.static"},
        )
        engine.template_libraries["authentik_core"] = tags
        nonces = set()
        with override_settings(CONTENT_SECURITY_POLICY=directives):
            for template_name in ("if/flow.html", "login/base_full.html", "if/user.html", "if/admin.html"):
                for _ in range(2):
                    request = request_factory.get("/identity/if/flow/default-authentication/")
                    middleware = middleware_class(lambda request: http_response())
                    middleware.process_request(request)
                    rendered = engine.get_template(template_name).render(
                        template_module.Context(
                            {
                                "request": request,
                                "ui_theme": "auto",
                                "flow": {"compatibility_mode": True},
                                "brand": {"branding_title": "owned fixture"},
                            }
                        )
                    )
                    response = middleware.process_response(request, http_response(rendered))
                    parser = NonceParser()
                    parser.feed(rendered)
                    self.assertGreater(len(parser.inline), 2)
                    nonce = str(request.csp_nonce)
                    self.assertEqual(set(parser.inline), {nonce})
                    self.assertNotIn(nonce, nonces)
                    nonces.add(nonce)
                    header = response["Content-Security-Policy"]
                    self.assertIn(f"'nonce-{nonce}'", header)
                    self.assertNotIn("'unsafe-inline'", header)
                    self.assertNotIn("'unsafe-eval'", header)
                    self.assertNotIn("'unsafe-hashes'", header)
                    self.assertIn("style-src-attr 'none'", header)
            request = request_factory.get("/identity/media/uploaded.html")
            middleware.process_request(request)
            response = http_response()
            response["Content-Security-Policy"] = "default-src 'none'; sandbox"
            self.assertEqual(
                middleware.process_response(request, response)["Content-Security-Policy"], "default-src 'none'; sandbox"
            )


if __name__ == "__main__":
    unittest.main()
