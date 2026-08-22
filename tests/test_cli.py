"""CLI smoke tests — no browser, no network."""

from __future__ import annotations

from click.testing import CliRunner

from moppscan import __version__
from moppscan.cli import main
from moppscan.cmd.context import GlobalOpts
from moppscan.cmd.scan import _threshold_met


def test_version():
    r = CliRunner().invoke(main, ["--version"])
    assert r.exit_code == 0
    assert __version__ in r.output


def test_help_lists_five_commands():
    r = CliRunner().invoke(main, ["--help"])
    assert r.exit_code == 0
    for name in ("all", "scan", "sca", "sspp", "exploit", "doctor"):
        assert name in r.output
    # Hidden aliases stay out of the public list
    assert "scan-bulk" not in r.output
    assert "payload-list" not in r.output


def test_all_help():
    r = CliRunner().invoke(main, ["all", "--help"])
    assert r.exit_code == 0
    assert "Discover URLs" in r.output


def test_scan_requires_target():
    r = CliRunner().invoke(main, ["scan"])
    assert r.exit_code != 0


def test_exploit_gated():
    r = CliRunner().invoke(main, ["exploit", "https://example.com"])
    assert r.exit_code != 0
    assert "confirm" in r.output.lower()


def test_run_alias_is_all():
    r = CliRunner().invoke(main, ["run", "--help"])
    assert r.exit_code == 0
    assert "Autopilot" in r.output or "phase" in r.output.lower() or "target" in r.output.lower()


def test_subcommand_help_is_not_hoisted_to_root():
    r = CliRunner().invoke(main, ["scan", "--help"])
    assert r.exit_code == 0
    assert "Usage: main scan" in r.output
    assert "--only-vuln" in r.output


def test_bare_target_uses_the_simple_scan_command():
    r = CliRunner().invoke(main, ["example.com", "--help"])
    assert r.exit_code == 0
    assert "Usage: main scan" in r.output


def test_doctor_help():
    r = CliRunner().invoke(main, ["doctor", "--help"])
    assert r.exit_code == 0
    assert "--fix" in r.output


def test_list_gadgets():
    r = CliRunner().invoke(main, ["exploit", "--list-gadgets"])
    assert r.exit_code == 0
    assert "jquery" in r.output.lower()


def test_global_flags_after_subcommand():
    """`moppscan scan URL --json` must work, not only `moppscan --json scan`."""
    r = CliRunner().invoke(main, ["scan", "-h"])
    assert r.exit_code == 0
    r = CliRunner().invoke(main, ["scan", "--json"])
    # missing target, but the flag must be accepted (not "No such option")
    assert "No such option" not in (r.output or "")
    assert r.exit_code != 0  # still needs a target


def test_tls_verification_is_default_and_insecure_is_opt_in():
    assert GlobalOpts().insecure is False
    r = CliRunner().invoke(main, ["-k", "scan"])
    assert "No such option" not in (r.output or "")


def test_sspp_is_gated():
    r = CliRunner().invoke(main, ["sspp", "https://example.com"])
    assert r.exit_code != 0
    assert "confirm" in r.output.lower()


def test_fail_on_uses_only_confirmed_evidence():
    assert not _threshold_met("never", 2, 1)
    assert _threshold_met("confirmed-source", 1, 0)
    assert not _threshold_met("confirmed-impact", 1, 0)
    assert _threshold_met("confirmed-impact", 1, 1)

    help_result = CliRunner().invoke(main, ["scan", "--help"])
    assert "--fail-on" in help_result.output
