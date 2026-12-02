"""Espressif's own SBOM manifests in an ESP-IDF tree (sbom.yml, .gitmodules sbom-*)."""

import json

from gangmu.cli import main
from gangmu.declared_espidf import read_espidf_sbom
from gangmu.fnsig import FunctionSignature
from gangmu.functions import function_hashes


def _w(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


WPA_SBOM = """name: 'wpa_supplicant'
version: '2.10'
cpe: cpe:2.3:a:w1.fi:wpa_supplicant:{}:*:*:*:*:*:*:*
supplier: 'Organization: Espressif Systems (Shanghai) CO LTD'
originator: 'Person: Jouni Malinen'
description: Espressif fork of wpa_supplicant
"""

GITMODULES = """# sbom-* keys feed Espressif's SBOM tool
[submodule "components/json/cJSON"]
\tpath = components/json/cJSON
\turl = ../../DaveGamble/cJSON.git
\tsbom-version = 1.7.18
\tsbom-cpe = cpe:2.3:a:cjson_project:cjson:{}:*:*:*:*:*:*:*
\tsbom-supplier = Person: Dave Gamble
\tsbom-url = https://github.com/DaveGamble/cJSON
\tsbom-cve-exclude-list = CVE-2024-31755 Resolved in v1.7.18

[submodule "components/spiffs/spiffs"]
\tpath = components/spiffs/spiffs
\turl = ../../pellepl/spiffs.git
\tsbom-version = 0.2-255-g0dbb3f71c5f6

[submodule "components/unity/unity"]
\tpath = components/unity/unity
\turl = ../../ThrowTheSwitch/Unity.git
\tsbom-version = v2.6.0-RC1

[submodule "components/bt/controller/lib_esp32"]
\tpath = components/bt/controller/lib_esp32
\turl = ../../espressif/esp32-bt-lib.git

[submodule "components/mqtt/esp-mqtt"]
\tpath = components/mqtt/esp-mqtt
\tsbom-version = 1.0
"""


def test_sbom_yml_and_gitmodules_are_read(tmp_path):
    _w(tmp_path / "components/wpa_supplicant/sbom.yml", WPA_SBOM)
    _w(tmp_path / ".gitmodules", GITMODULES)
    for d in ("json/cJSON", "spiffs/spiffs", "unity/unity", "bt/controller/lib_esp32"):
        _w(tmp_path / "components" / d / "x.c", "int x;\n")
    found = {d.name: d for d in read_espidf_sbom(tmp_path)}
    # esp-mqtt is not checked out; the bt library states nothing
    assert set(found) == {"wpa_supplicant", "cJSON", "spiffs", "Unity"}
    wpa = found["wpa_supplicant"]
    assert wpa.cpe == "cpe:2.3:a:w1.fi:wpa_supplicant:2.10:*:*:*:*:*:*:*"
    assert wpa.supplier == "Espressif Systems (Shanghai) CO LTD"
    assert "Jouni Malinen" in wpa.description and wpa.version_is_upstream
    cjson = found["cJSON"]
    assert cjson.version == "1.7.18" and cjson.supplier == "Dave Gamble"
    assert "CVE-2024-31755" in cjson.description
    assert not found["spiffs"].version_is_upstream     # git describe names a commit
    assert found["Unity"].version == "2.6.0-RC1"


def _fn(i, variant=1):
    return (f"int fn{i}(int x) {{ int y = x * {i} + {variant}; "
            f"while (y > {i}) {{ y -= 3; }} if (y % 5 == {i % 5}) {{ y ^= {i}; }} "
            f"return y + x; }}\n")


def test_a_partial_resemblance_the_vendor_manifest_names_is_the_component(tmp_path):
    # Two thirds of the directory's functions are hostap 2.10's, the rest Espressif's:
    # alone that is a "possible"; with Espressif's sbom.yml it is the component.
    upstream = "".join(_fn(i) for i in range(1, 61))
    rules = tmp_path / "rules"
    rules.mkdir()
    hashes = function_hashes(upstream.encode())
    digest = FunctionSignature.build([("2.9", hashes, set()), ("2.10", hashes, set())]
                                     ).write(rules / "hostap.fnsig")
    (rules / "hostap.yaml").write_text(f"""id: test/hostap
component:
  ships_as: wpa_supplicant
  path_globs: ['**/wpa_supplicant']
upstream:
  name: hostap
  purl: pkg:generic/hostap
  cpe: cpe:2.3:a:w1.fi:hostapd:*:*:*:*:*:*:*:*
  cpe_aliases: ['cpe:2.3:a:w1.fi:wpa_supplicant:*:*:*:*:*:*:*:*']
  source: {{kind: git, url: 'https://example.invalid/hostap', ref: hostap_2_10}}
identity:
  include: ['**/*.c']
  functions:
    file: hostap.fnsig
    sha256: {digest}
    count: 0
    versions: ["2.9", "2.10"]
""")
    tree = tmp_path / "tree"
    wpa = tree / "components/wpa_supplicant"
    _w(wpa / "src/upstream.c", "".join(_fn(i) for i in range(1, 16)))
    _w(wpa / "esp_supplicant/esp.c", "".join(_fn(i, 7) for i in range(500, 530)))
    out = tmp_path / "out.json"

    def scan():
        assert main(["scan", str(tree), "--rules", str(rules), "--format", "json",
                     "-o", str(out)]) == 0
        return json.loads(out.read_text())

    before = scan()
    assert not before["findings"] and before["possible"][0]["rule_id"] == "test/hostap"
    _w(wpa / "sbom.yml", WPA_SBOM)
    (found,) = scan()["findings"]
    assert found["rule_id"] == "test/hostap"
    assert found["directory"].startswith("components/wpa_supplicant")
    assert found["version"] == "2.10" and found["identity_confidence"] >= 0.8
    assert found["vendor_name"] in (None, "Espressif Systems (Shanghai) CO LTD")
