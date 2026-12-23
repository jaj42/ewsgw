"""The daemon: one back end, the enabled front ends, and their lifecycle."""

from __future__ import annotations

import asyncio
import logging
import signal

from ewsgw import __version__
from ewsgw.auth import CredentialResolver
from ewsgw.backend import Backend, create_backend
from ewsgw.config import Config
from ewsgw.frontend import Frontend, create_frontends

__all__ = ["Server", "run"]

log = logging.getLogger("ewsgw.server")

STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)


class Server:
    """Builds everything from the config. ``backend`` can be injected by tests."""

    def __init__(self, cfg: Config, backend: Backend | None = None) -> None:
        self.backend = backend if backend is not None else create_backend(cfg.backend)
        resolver = CredentialResolver(cfg.auth.mode, cfg.accounts)
        self.frontends: list[Frontend] = create_frontends(cfg, self.backend, resolver)

    async def start(self) -> None:
        """Start every front end, or none: if one cannot bind, all are stopped."""
        try:
            for frontend in self.frontends:
                await frontend.start()
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        """Stop the front ends first, so that nothing uses the back end when it closes."""
        results = await asyncio.gather(*(f.stop() for f in self.frontends), return_exceptions=True)
        for frontend, result in zip(self.frontends, results, strict=True):
            if isinstance(result, BaseException):
                log.error("stopping %s failed", frontend.name, exc_info=result)
        await self.backend.close()


async def run(cfg: Config) -> None:
    """Serve until SIGTERM or SIGINT. Raises ``OSError`` if a listener cannot bind."""
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    def on_signal(sig: signal.Signals) -> None:
        log.info("%s received, stopping", sig.name)
        stop.set()
        # A second signal kills the process, in case a call to Exchange hangs.
        for s in STOP_SIGNALS:
            loop.remove_signal_handler(s)
            signal.signal(s, signal.SIG_DFL)

    for sig in STOP_SIGNALS:
        loop.add_signal_handler(sig, on_signal, sig)

    server = Server(cfg)
    await server.start()
    log.info("ewsgw %s ready, serving %s", __version__, cfg.backend.url)
    try:
        await stop.wait()
    finally:
        await server.stop()
    log.info("stopped")
