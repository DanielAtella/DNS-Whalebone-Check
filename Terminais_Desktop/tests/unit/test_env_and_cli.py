"""Testes unitários de .env, CLI e Menu Interativo."""

from pathlib import Path

from dns_whalebone_check.adapters.inbound.cli import (
    parse_args,
    parse_cli_edns0,
    resolve_execution_mode,
)
from dns_whalebone_check.adapters.inbound.env_loader import load_env_config
from dns_whalebone_check.adapters.inbound.menu import InteractiveMenuAdapter
from dns_whalebone_check.domain.models import ExecutionMode


def test_load_env_without_edns0_returns_empty_list(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("DNS_SERVERS=8.8.8.8,1.1.1.1\nDOMAINS=example.com\n", encoding="utf-8")

    cfg = load_env_config(str(env_file))
    assert cfg.dns_servers == ["8.8.8.8", "1.1.1.1"]
    assert cfg.domains == ["https://example.com"]
    assert cfg.edns0_options == []


def test_load_env_with_multiple_edns0_pairs(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "EXECUTION_MODE=sandbox",
                "EDNS0_CODE_1=65001",
                "EDNS0_ID_1=11:22:33:44:55:66@aa:bb:cc:dd:ee:ff",
                "EDNS0_CODE_2=65002",
                "EDNS0_ID_2=11:22:33:44:55:66",
            ]
        ),
        encoding="utf-8",
    )

    cfg = load_env_config(str(env_file))
    assert cfg.execution_mode == ExecutionMode.SANDBOX_PROXY
    assert len(cfg.edns0_options) == 2
    assert cfg.edns0_options[0].code == 65001
    assert cfg.edns0_options[0].payload_id == "11:22:33:44:55:66@aa:bb:cc:dd:ee:ff"
    assert cfg.edns0_options[1].code == 65002
    assert cfg.edns0_options[1].payload_id == "11:22:33:44:55:66"


def test_cli_flags_and_execution_mode_precedence(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("EXECUTION_MODE=system\n", encoding="utf-8")
    env_cfg = load_env_config(str(env_file))

    args = parse_args(["--dns", "8.8.8.8", "--use-case", "1", "--sandbox", "--edns0", "65001=aa:bb"])
    assert args.dns == ["8.8.8.8"]
    assert resolve_execution_mode(args, env_cfg) == ExecutionMode.SANDBOX_PROXY
    opts = parse_cli_edns0(args.edns0)
    assert len(opts) == 1 and opts[0].code == 65001


def test_interactive_menu_offers_clear_sandbox_vs_system_choice(capsys):
    answers = iter(["1", "1", "1", "n"])
    menu = InteractiveMenuAdapter(input_fn=lambda _: next(answers))
    label, dns_list, mode, export_cfg, existing = menu.run_interactive_menu()

    captured = capsys.readouterr().out
    assert "Modo Sandbox" in captured
    assert "Modo Sistema" in captured
    assert mode == ExecutionMode.SANDBOX_PROXY
    assert dns_list == ["10.36.41.114", "8.8.8.8"]
    assert existing is None
    assert export_cfg.archive_format == "none"
