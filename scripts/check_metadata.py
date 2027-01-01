"""Check release pins and MCP documentation without importing the server (Python 3.11+)."""

import ast
import json
import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "git+https://github.com/8uggy-sec/mal-mcp.git"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, encoding="utf-8").strip()


def check(condition, message):
    if not condition:
        raise SystemExit(f"Metadata error: {message}")


def check_release(manifest):
    tags = git("tag", "--merged", "HEAD", "--sort=-version:refname").splitlines()
    tag = next((t for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t)), None)
    check(tag, "No stable release tag in this checkout. Fetch the full history and tags.")
    sha = git("rev-parse", f"refs/tags/{tag}^{{commit}}")
    released = tomllib.loads(git("show", f"{sha}:pyproject.toml"))["project"]["version"]
    check(tag == f"v{released}", f"{tag} disagrees with its pyproject.toml")

    options = manifest["deploymentOptions"]
    check(len(options) == 1 and options[0]["installationMethod"] == "uvx", "Expected one uvx deployment")
    args = ["--python", "3.13", "--from", f"{SOURCE}@{sha}", "mal-mcp"]
    connection = {"type": "stdio", "command": "uvx", "args": args}
    check(options[0]["connection"] == connection, f"Expected a stdio connection pinned to {tag} ({sha})")

    for path in ("README.md", "docs/installation.md", "docs/configuration.md"):
        body = read(path)
        refs = re.findall(re.escape(SOURCE) + r"@([^\"'\s]+)", body)
        if path == "README.md":
            check('uvx --python 3.13 --from "$repo@$rev" mal-mcp --static-only --status' in body,
                  "Check the quickstart Python selection and static-only status command")
            match = re.search(r"^\$rev = '([^']+)'$", body, re.MULTILINE)
            check(match and match[1] == sha, f"README PowerShell revision must be {sha}")
            link = f"[mal-mcp {released}](https://github.com/8uggy-sec/mal-mcp/releases/tag/{tag})"
            check(link in body, f"README must link to {tag} with the matching version")
        if path == "docs/installation.md":
            check(f"version `{released}`" in body, f"Check the expected version in {path}")
            check("uvx --python 3.13 --from $source mal-mcp --static-only --status" in body,
                  "Check Python selection in the uvx installation guide")
        check(refs and set(refs) == {sha}, f"Check all uvx pins in {path} against {tag}")
    return released, sha


def check_discovery(tree, manifest, label):
    for kind in ("tool", "prompt", "resource"):
        entries = manifest[kind + "s"]
        declared = {}
        for node in tree.body:
            if not isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
                continue
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and ast.unparse(dec.func) == f"mcp.{kind}":
                    declared[node.name] = (node, dec)

        names = [item["name"] for item in entries]
        check(sorted(names) == sorted(declared), f"{label} {kind} inventory differs from lhm.plugin.json")
        for item in entries:
            name = item["name"]
            func, decorator = declared[name]
            check(item["description"].strip() == ast.get_docstring(func), f"{label} {name} description")
            if kind == "resource":
                check(item["uri"] == ast.literal_eval(decorator.args[0]), f"{label} {name} URI")
            if kind == "tool":
                schema = item["inputSchema"]
                params = func.args
                args = [a.arg for a in params.args]
                required = args[:len(args) - len(params.defaults)]
                for param, default in zip(params.kwonlyargs, params.kw_defaults):
                    args.append(param.arg)
                    if default is None:
                        required.append(param.arg)
                check(set(args) == set(schema["properties"]), f"{label} {name} input names")
                check(set(required) == set(schema.get("required", [])), f"{label} {name} required inputs")


def static_count(tree):
    """Count the explicit allowlist and the file-only wrappers registered separately."""
    profile = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_static_server")
    names = set()
    for node in profile.body:
        if isinstance(node, ast.For) and isinstance(node.iter, ast.Tuple):
            names.update(tool.id for tool in node.iter.elts)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and ast.unparse(dec.func) == "server.tool":
                    names.add(next(ast.literal_eval(k.value) for k in dec.keywords if k.arg == "name"))
    return len(names)


def main():
    manifest = json.loads(read("lhm.plugin.json"))
    version = tomllib.loads(read("pyproject.toml"))["project"]["version"]
    check(manifest["version"] == version, "Manifest and package versions differ")
    released, sha = check_release(manifest)
    current = ast.parse(read("server.py"))
    pinned = ast.parse(git("show", f"{sha}:server.py"))
    check_discovery(current, manifest, "Working tree")
    # Before the next tag exists, examples still install the last release.
    if version == released:
        check_discovery(pinned, manifest, f"v{released}")

    tools = sorted(entry["name"] for entry in manifest["tools"])
    table = re.findall(r"^\| `(\w+)` \|", read("docs/tools.md"), re.MULTILINE)
    check(sorted(table) == tools, "docs/tools.md must list each tool once")
    full, static = len(tools), static_count(current)
    counts = re.findall(r"\b(\d+) tools\b", manifest["description"])
    check(counts == [str(full), str(static)], "Check full and static counts in the manifest description")
    check(f"registers {full} tools" in read("docs/tools.md"), "Check full tool count in docs/tools.md")
    readme = read("README.md")
    full_counts = re.findall(r"\b(\d+) tools\b", readme)
    check(set(full_counts) == {str(full)}, "Check full tool counts in README.md")
    check(f"{static_count(pinned)} registered tools" in readme, "Check static quickstart count")
    if version == released:
        expected = f"{full} registered tools in the full profile and {static} in the static-only profile"
        check(expected in read("docs/installation.md"), "Check profile counts in docs/installation.md")
    print(f"Checked {full} full and {static} static tools, manifest {version} and v{released} ({sha[:12]})")


if __name__ == "__main__":
    main()
