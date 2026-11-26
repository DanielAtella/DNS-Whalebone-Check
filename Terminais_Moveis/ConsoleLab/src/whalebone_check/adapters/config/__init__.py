"""Adaptador de configuracao tipada em cascata (.env -> os.environ -> CLI)."""

from .env_loader import EnvConfigLoader

__all__ = ["EnvConfigLoader"]
