"""A release the project's own manifest names inside the span the functions give
narrows the span to it (Tasmota's MFRC522: 1.4.3~1.4.9 and library.json 1.4.7)."""

import json

from gangmu.cli import main
from gangmu.fnsig import FunctionSignature
from gangmu.functions import function_hashes


def _fn(i, variant):
    return (f"int fn{i}(int x) {{ int y = x * {i} + {variant}; "
            f"while (y > {i}) {{ y -= 3; }} if (y % 5 == {i % 5}) {{ y ^= {i}; }} "
            f"return y + x; }}\n")


OLD = "".join(_fn(i, 1) for i in range(1, 24))       # 1.0.0 and 1.1.0 alike
# 1.2.0 drops fn18..fn23, which is what tells the two older releases from it
NEW = "".join(_fn(i, 1) for i in range(1, 18)) + "".join(_fn(100 + i, 2) for i in range(6))


def _setup(tmp_path, declared):
    rules = tmp_path / "rules"
    rules.mkdir()
    versions = ("1.0.0", "1.1.0", "1.2.0")
    sets = [("1.0.0", function_hashes(OLD.encode()), set()),
            ("1.1.0", function_hashes(OLD.encode()), set()),
            ("1.2.0", function_hashes(NEW.encode()), set())]
    digest = FunctionSignature.build(sets).write(rules / "tiny.fnsig")
    (rules / "tiny.yaml").write_text(f"""id: test/tiny
component:
  ships_as: tiny
  path_globs: ['**/tiny']
upstream:
  name: tiny
  purl: pkg:generic/tiny
  cpe_status: 'none-in-nvd: test fixture'
  source: {{kind: git, url: 'https://example.invalid/tiny', ref: v1.2.0}}
identity:
  include: ['*.c', '*.h']
  functions:
    file: tiny.fnsig
    sha256: {digest}
    count: 0
    versions: {list(versions)}
""")
    tree = tmp_path / "tree"
    lib = tree / "lib" / "tiny"
    lib.mkdir(parents=True)
    (tree / "platformio.ini").write_text("[env:a]\nplatform = espressif32\n")
    (lib / "tiny.c").write_text(OLD)
    (lib / "library.json").write_text(json.dumps({"name": "tiny", "version": declared}))
    out = tmp_path / "out.json"
    assert main(["scan", str(tree), "--rules", str(rules), "--format", "json",
                 "-o", str(out)]) == 0
    (found,) = [f for f in json.loads(out.read_text())["findings"]
                if f["directory"] == "lib/tiny"]
    return found


def test_a_declared_release_inside_the_span_narrows_it(tmp_path):
    found = _setup(tmp_path, "1.0.0")
    assert found["rule_id"] == "test/tiny"
    assert (found["version"], found["version_source"]) == ("1.0.0", "declared")
    assert "pkg:generic/tiny@1.0.0" == found["purl"]


def test_a_declared_release_outside_the_span_is_left_to_a_reviewer(tmp_path):
    found = _setup(tmp_path, "1.2.0")
    assert found["version"] == "1.0.0~1.1.0"
    assert any("a reviewer should decide" in e["summary"] for e in found["evidence"])
