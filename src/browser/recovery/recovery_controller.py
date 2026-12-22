import logging

from browser.contracts.providers import ProviderAdapter
from browser.observability import METRICS

log = logging.getLogger(__name__)


class RecoveryController:
    async def restart(self, adapter: ProviderAdapter) -> bool:
        METRICS.increment("adapter_restarts")
        try:
            await adapter.close()
        except Exception as error:  # noqa: BLE001
            log.warning("Adapter close failed during recovery: %s", type(error).__name__)
        try:
            await adapter.initialize()
            return (await adapter.health_check()).available
        except Exception as error:  # noqa: BLE001
            log.warning("Adapter restart failed: %s", type(error).__name__)
            return False
