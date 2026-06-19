"""CLI behavior tests."""

from __future__ import annotations

from click.testing import CliRunner

from panscrub.cli import main


def test_restore_in_place_is_rejected(tmp_path):
    src = tmp_path / "advice.txt"
    src.write_text("some text")
    mp = tmp_path / "m.panscrub-map.json"
    mp.write_text('{"version": 1, "ipv4_key": "00", "ipv6_key": "00"}')

    result = CliRunner().invoke(
        main, [str(src), "--restore", "--map", str(mp), "--in-place"]
    )
    assert result.exit_code != 0
    assert "in-place" in result.output


def test_level2_writes_mapping_and_anonymizes(tmp_path):
    src = tmp_path / "cfg.xml"
    src.write_text("<config><ip-netmask>10.9.8.7/32</ip-netmask></config>")
    out = tmp_path / "out.xml"
    mp = tmp_path / "cfg.panscrub-map.json"

    result = CliRunner().invoke(
        main, [str(src), "--level", "2", "-o", str(out), "--map", str(mp)]
    )
    assert result.exit_code == 0
    assert mp.exists()
    assert "10.9.8.7" not in out.read_text()
