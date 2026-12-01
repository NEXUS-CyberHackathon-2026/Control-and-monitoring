from dataclasses import dataclass

from app.clients.contain_client import ContainClient
from app.clients.detect_client import DetectClient
from app.clients.generator_client import GeneratorClient
from app.clients.investigate_client import InvestigateClient
from app.clients.parser_client import ParserClient
from app.clients.recover_client import RecoverClient
from app.config import Settings, get_settings


@dataclass(frozen=True)
class ServiceClients:
    parser: ParserClient
    detect: DetectClient
    investigate: InvestigateClient
    contain: ContainClient
    recover: RecoverClient
    generator: GeneratorClient


def create_clients(settings: Settings | None = None) -> ServiceClients:
    configuration = settings or get_settings()
    timeout = configuration.service_timeout_seconds
    return ServiceClients(
        parser=ParserClient(configuration.parser_service_url, timeout),
        detect=DetectClient(configuration.detect_service_url, timeout),
        investigate=InvestigateClient(configuration.investigate_service_url, timeout),
        contain=ContainClient(configuration.contain_service_url, timeout),
        recover=RecoverClient(configuration.recover_service_url, timeout),
        generator=GeneratorClient(configuration.generator_service_url, timeout),
    )
