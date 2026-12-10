"""Regression tests for Actor entrypoint import safety and Standby port resolution."""

from __future__ import annotations

import importlib

import pytest


def test_import_src_main_succeeds() -> None:
    mod = importlib.import_module("src.main")
    assert callable(mod.main)
    assert callable(mod.resolve_standby_port)


def test_resolve_standby_port_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    from src.main import resolve_standby_port

    monkeypatch.delenv("ACTOR_STANDBY_PORT", raising=False)
    monkeypatch.delenv("APIFY_CONTAINER_PORT", raising=False)
    assert resolve_standby_port() == 4321

    monkeypatch.setenv("APIFY_CONTAINER_PORT", "8085")
    assert resolve_standby_port() == 8085

    monkeypatch.setenv("ACTOR_STANDBY_PORT", "9095")
    assert resolve_standby_port() == 9095

    monkeypatch.setenv("ACTOR_STANDBY_PORT", "invalid")
    monkeypatch.delenv("APIFY_CONTAINER_PORT", raising=False)
    assert resolve_standby_port() == 4321
