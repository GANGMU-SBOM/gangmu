"""Claims made at a directory that only encloses the copy go to the copy.

Two libraries in folders no rule expects and with no licence file are found only at
the scan root; the root takes one winner, so one of them was lost."""

import json

from gangmu.cli import main
from gangmu.fnsig import FunctionSignature
from gangmu.functions import function_hashes


def _fn(i, variant=1):
    return (f"int fn{i}(int x) {{ int y = x * {i} + {variant}; "
            f"while (y > {i}) {{ y -= 3; }} if (y % 5 == {i % 5}) {{ y ^= {i}; }} "
            f"return y + x; }}\n")


def _code(start, count, variant=1):
    return "".join(_fn(start + i, variant) for i in range(count))


def _rule(rules, name, code):
    hashes = function_hashes(code.encode())
    digest = FunctionSignature.build(
        [("1.0", hashes, set()), ("2.0", hashes, set())]).write(rules / f"{name}.fnsig")
    (rules / f"{name}.yaml").write_text(f"""id: test/{name}
component:
  ships_as: {name}-lib
upstream:
  name: {name}
  purl: pkg:generic/{name}
  cpe_status: 'none-in-nvd: test fixture'
  source: {{kind: git, url: 'https://example.invalid/{name}', ref: v2.0}}
identity:
  include: ['**/*.c', '**/*.h']
  functions:
    file: {name}.fnsig
    sha256: {digest}
    count: 0
    versions: ["1.0", "2.0"]
""")


def _scan(tmp_path, *extra):
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)
    alpha, beta = _code(100, 40), _code(500, 40)
    _rule(rules, "alpha", alpha)
    _rule(rules, "beta", beta)
    tree = tmp_path / "tree"
    for path, text in {"components/alpha3/src/alpha.c": alpha,
                       "components/beta_v2/beta.c": beta,
                       "app/main.c": _code(5000, 120, 3),
                       "LICENSE": "MIT\n"}.items():
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_text(text)
    out = tmp_path / "out.json"
    assert main(["scan", str(tree), "--rules", str(rules), "--format", "json",
                 "-o", str(out), *extra]) == 0
    return {(f["rule_id"], f["directory"]) for f in json.loads(out.read_text())["findings"]}


def test_each_copy_found_only_at_the_root_is_reported_where_it_is(tmp_path):
    assert _scan(tmp_path, "--no-loose") == {("test/alpha", "components/alpha3/src"),
                                             ("test/beta", "components/beta_v2")}
