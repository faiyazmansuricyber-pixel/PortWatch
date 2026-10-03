"""Parser-driven command reference completeness tests."""

import argparse

from portwatch.cli import _command_examples, _export_manual, _subparser_map, build_parser


def test_every_command_and_option_has_help_text() -> None:
    parser = build_parser()
    for action in parser._actions:
        if action.option_strings:
            assert action.help and action.help.strip(), action.option_strings
    for name, command_parser in _subparser_map(parser).choices.items():
        assert command_parser.description, name
        for action in command_parser._actions:
            if action.option_strings:
                assert action.help and action.help.strip(), (name, action.option_strings)


def test_manual_export_creates_every_command_page(tmp_path) -> None:
    parser = build_parser()
    paths = _export_manual(parser, tmp_path)
    commands = _subparser_map(parser).choices
    assert (tmp_path / "MANUAL.md").exists()
    for command, command_parser in commands.items():
        page = tmp_path / "docs" / "commands" / f"{command}.md"
        assert page.exists()
        contents = page.read_text(encoding="utf-8")
        assert f"# portwatch {command}" in contents
        for action in command_parser._actions:
            if action.option_strings:
                assert any(option in contents for option in action.option_strings)
    assert len(paths) == len(commands) + 1


def test_scan_parser_exposes_ipv6_timing_resume_and_raw_flags(tmp_path) -> None:
    parser = build_parser()
    commands = _subparser_map(parser).choices
    scan_args = commands["scan"].format_help()
    assert "-4" in scan_args and "-6" in scan_args
    assert "--timing" in scan_args
    assert "--resume" in scan_args
    assert "--checkpoint-file" in scan_args
    assert "--syn" in scan_args and "--os" in scan_args
    assert "--syn-banners" in scan_args and "--no-syn-banners" in scan_args
    assert "default:" in scan_args
    assert len(_command_examples("scan")) == 6
    assert scan_args.count("portwatch scan ") == 6
    page = _export_manual(parser, tmp_path)[0].read_text(encoding="utf-8")
    assert "default:" in page
    assert page.count("portwatch scan ") >= 6
    scan_page = (tmp_path / "docs" / "commands" / "scan.md").read_text(encoding="utf-8")
    assert "--threads`: Maximum concurrent I/O workers; effective default 200 (home profile: 100). (default: None)" in scan_page
    assert "--fingerprints-file`: Editable JSON OS fingerprint catalog (default: 'fingerprints.json')" in scan_page
    assert "\x1b[" not in page