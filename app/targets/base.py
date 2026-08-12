from abc import ABC, abstractmethod


class DeployTarget(ABC):
    @abstractmethod
    async def deploy(self, recorder=None) -> None: ...
