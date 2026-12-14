"""Vercel Flask entry point."""

from driftpact.hosted import make_app

app = make_app()
