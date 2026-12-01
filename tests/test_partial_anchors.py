"""An anchor recorded for one release says the file is that release's, not that the
tree is: most generated rules hash only their newest release's files, and a header
that did not change since an older one matches it too (MFRC522 1.4.7 in Tasmota)."""

import hashlib
import json

from gangmu.cli import main
from gangmu.fnsig import FunctionSignature
from gangmu.functions import function_hashes


def _fn(i, variant):
    return (f"int fn{i}(int x) {{ int y = x * {i} + {variant}; "
            f"while (y > {i}) {{ y -= 3; }} if (y % 5 == {i % 5}) {{ y ^= {i}; }} "
            f"return y + x; }}\n")


HEADER = "#ifndef TINY_H\n#define TINY_H\nint fn1(int x);\n#endif\n"
COMMON = "".join(_fn(i, 1) for i in range(1, 20))


def _release(n):
    """Releases 1..3 share fn1..fn19; each also has fn100.. of its own."""
    return COMMON + "".join(_fn(100 + i, n) for i in range(8))


def _rules(tmp_path, anchored, others=()):
    rules = tmp_path / "rules"
    rules.mkdir()
    versions = ("1.0.0", "1.1.0", "1.2.0")
    sets = [(v, function_hashes(_release(n).encode()), set())
            for n, v in enumerate(versions, 1)]
    digest = FunctionSignature.build(sets).write(rules / "tiny.fnsig")
    header = hashlib.sha256(HEADER.encode()).hexdigest()
    anchor = "\n".join([f"        {v}: {header}" for v in anchored]
                       + [f"        {v}: {'ab' * 32}" for v in others])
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
  anchors:
    - path: tiny.h
      sha256:
{anchor}
  functions:
    file: tiny.fnsig
    sha256: {digest}
    count: 0
    versions: {list(versions)}
""")
    return rules


def _scan(tmp_path, rules):
    tree = tmp_path / "tree" / "tiny"
    tree.mkdir(parents=True)
    (tree / "tiny.h").write_text(HEADER)
    (tree / "tiny.c").write_text(_release(1))        # the 1.0.0 release
    (tree / "LICENSE").write_text("MIT\n")
    out = tmp_path / "out.json"
    assert main(["scan", str(tmp_path / "tree"), "--rules", str(rules),
                 "--format", "json", "-o", str(out)]) == 0
    (found,) = json.loads(out.read_text())["findings"]
    return found


def test_an_anchor_hashed_for_the_newest_release_only_gives_way_to_the_functions(tmp_path):
    found = _scan(tmp_path, _rules(tmp_path, ["1.2.0"]))
    assert found["version"] == "1.0.0" and found["version_source"] == "functions"
    assert any("records the anchored file's hash for 1.2.0 only" in e["summary"]
               for e in found["evidence"])


def test_an_anchor_recorded_for_every_release_still_decides(tmp_path):
    # The rule hashes the file in every release, and only 1.2.0's matches: the file
    # was changed after the releases the functions name, so it says which one it is.
    found = _scan(tmp_path, _rules(tmp_path, ["1.2.0"], others=["1.1.0", "1.0.0"]))
    assert (found["version"], found["version_source"]) == ("1.2.0", "anchor")
