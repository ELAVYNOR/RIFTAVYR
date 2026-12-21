from security_analyzer.browser import run_browser_capture
from security_analyzer.tools.adapters.base import StageAdapter


class BrowserCaptureAdapter(StageAdapter):
    stage_id = "browser_capture"
    count_keys = {"browser/crawl_routes.json": "endpoints"}

    def __init__(self):
        super().__init__(run_browser_capture)
