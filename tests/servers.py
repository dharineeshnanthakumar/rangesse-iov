"""Serve an ASGI app over real HTTP on a random free port, in a thread, for a test."""

from rangesse.serving import serve_in_thread as serving

__all__ = ["serving"]
