from security_analyzer.discovery import run_directory_discovery, run_domain_enumeration
from security_analyzer.tools.adapters.base import StageAdapter


class DomainEnumerationAdapter(StageAdapter):
    stage_id = "domain_enumeration"
    count_keys = {"discovery/subdomains.json": "hosts"}

    def __init__(self):
        super().__init__(run_domain_enumeration)


class DirectoryDiscoveryAdapter(StageAdapter):
    stage_id = "directory_discovery"
    count_keys = {"discovery/directories.json": "paths"}

    def __init__(self):
        super().__init__(run_directory_discovery)
