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


def _rule(rules, name, code, subset=False, newer=""):
    hashes = function_hashes(code.encode())
    digest = FunctionSignature.build(
        [("1.0", hashes, set()), ("2.0", hashes | function_hashes(newer.encode()), set())]
    ).write(rules / f"{name}.fnsig")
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
""" + ("    subset: true\n" if subset else ""))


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


def test_a_project_found_at_the_root_is_not_given_up_for_a_fragment_below(tmp_path):
    # PX4 scanned whole: its own code is an eighth of the tree (NuttX and the rest
    # are submodules), and one driver directory with a licence of its own matches
    # the PX4 rule on its own. That directory is a fragment of the copy at the root,
    # not the copy: the root keeps the finding.
    rules = tmp_path / "rules"
    rules.mkdir()
    proj = {f"{'src' if m < 4 else 'boards'}/mod{m}/m{m}.c": _code(1000 + 60 * m, 60)
            for m in range(6)}
    # 2.0 adds functions under boards/: the whole tree says 2.0, a driver alone a span
    added = _code(9000, 30)
    _rule(rules, "proj", "".join(proj.values()), subset=True, newer=added)
    proj["boards/mod5/new.c"] = added
    tree = tmp_path / "tree"
    files = {**proj, "LICENSE": "BSD\n", "src/mod0/LICENSE": "BSD\n",
             "platforms/rtos/kernel.c": _code(20000, 900, 5)}
    for path, text in files.items():
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_text(text)
    out = tmp_path / "out.json"
    assert main(["scan", str(tree), "--rules", str(rules), "--format", "json",
                 "-o", str(out), "--no-loose"]) == 0
    found = {(f["rule_id"], f["directory"]) for f in json.loads(out.read_text())["findings"]}
    assert found == {("test/proj", ".")}
    (only,) = json.loads(out.read_text())["findings"]
    assert only["version"] == "2.0"
