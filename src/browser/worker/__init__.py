import asyncio
import signal

from browser.browser_gateway import BrowserGateway


async def _serve() -> None:
    gateway = BrowserGateway.from_env()
    await gateway.initialize()
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signum, stopped.set)
        except NotImplementedError:
            signal.signal(signum, lambda *_: loop.call_soon_threadsafe(stopped.set))
    try:
        await stopped.wait()
    finally:
        await gateway.shutdown()


def main() -> None:
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
