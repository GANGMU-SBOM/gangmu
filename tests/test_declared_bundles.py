"""``identity.bundles``: a host rule stating which library it carries a copy of.

SQLite's amalgamation is a fifth of POCO and two fifths of WCDB: too large a part of
the host for the signatures to tell a bundle from a fork, so the functions they share
were nobody's, and a SQLite copy found nothing of its own to be identified by."""

import json

import pytest

from gangmu.cli import main
from gangmu.fnsig import FunctionSignature
from gangmu.functions import function_hashes
from gangmu.rules.loader import load_rules
from gangmu.rules.schema import RuleError


def _fn(i, variant=1):
    return (f"int fn{i}(int x) {{ int y = x * {i} + {variant}; "
            f"while (y > {i}) {{ y -= 3; }} if (y % 5 == {i % 5}) {{ y ^= {i}; }} "
            f"return y + x; }}\n")


LIB = "".join(_fn(i) for i in range(1, 61))                  # 60 functions
HOST = LIB + "".join(_fn(1000 + i) for i in range(80))       # the copy is 43% of it


def _rule(rules, name, code, bundles=None):
    hashes = function_hashes(code.encode())
    digest = FunctionSignature.build(
        [("1.0", hashes, set()), ("2.0", hashes, set())]).write(rules / f"{name}.fnsig")
    extra = f"  bundles: {json.dumps(bundles)}\n" if bundles else ""
    (rules / f"{name}.yaml").write_text(f"""id: test/{name}
component:
  ships_as: {name}
upstream:
  name: {name}
  purl: pkg:generic/{name}
  cpe_status: 'none-in-nvd: test fixture'
  source: {{kind: git, url: 'https://example.invalid/{name}', ref: v2.0}}
identity:
  include: ['*.c', '*.h']
{extra}  functions:
    file: {name}.fnsig
    sha256: {digest}
    count: 0
    versions: ["1.0", "2.0"]
""")


def _scan(tmp_path, bundles):
    rules = tmp_path / "rules"
    rules.mkdir()
    _rule(rules, "sqlitish", LIB)
    _rule(rules, "pocoish", HOST, bundles)
    tree = tmp_path / "tree" / "third_party" / "sqlitish"
    tree.mkdir(parents=True)
    (tree / "sqlitish.c").write_text(LIB)
    (tree / "LICENSE").write_text("public domain\n")
    out = tmp_path / "out.json"
    assert main(["scan", str(tmp_path / "tree"), "--rules", str(rules), "--format",
                 "json", "-o", str(out)]) == 0
    return [f["rule_id"] for f in json.loads(out.read_text())["findings"]]


def test_without_the_statement_the_shared_functions_are_nobodys(tmp_path):
    assert _scan(tmp_path, None) == []


def test_a_stated_bundle_leaves_them_to_the_bundled_library(tmp_path):
    assert _scan(tmp_path, ["test/sqlitish"]) == ["test/sqlitish"]


def test_bundles_must_name_rules(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    _rule(rules, "pocoish", HOST, ["sqlite"])
    with pytest.raises(RuleError):
        load_rules(rules, strict=True)
