from security_analyzer.intelligence import run_api_js_intelligence
from security_analyzer.tools.adapters.base import StageAdapter


class ApiJsAdapter(StageAdapter):
    stage_id = "api_js_intelligence"
    count_keys = {
        "analysis/api_catalog.json": "operations",
        "analysis/javascript_intel.json": "bundles",
    }

    def __init__(self):
        super().__init__(run_api_js_intelligence)
