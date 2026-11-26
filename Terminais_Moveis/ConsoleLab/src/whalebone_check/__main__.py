"""Permite executar `python3 -m whalebone_check` diretamente."""

from .cli.main import main

if __name__ == "__main__":
    raise SystemExit(main())
