"""Proxy integration primitives for Burp and native browser traffic."""
from security_analyzer.integrations.proxy.adapters import (
    from_browser_exchange,
    from_burp_exchange,
    from_requests_response,
    from_scanner_observation,
)
from security_analyzer.integrations.proxy.api_schema import OpenAPIRequestPlanner
from security_analyzer.integrations.proxy.http_models import HTTPExchange, HTTPRequest, HTTPResponse
from security_analyzer.integrations.proxy.method_discovery import analyze_allowed_methods
from security_analyzer.integrations.proxy.parameter_analysis import ParameterAnalyzer
from security_analyzer.integrations.proxy.replay_engine import ReplayEngine
from security_analyzer.integrations.proxy.request_engine import RequestEngine
from security_analyzer.integrations.proxy.request_mutator import RequestMutator
from security_analyzer.integrations.proxy.response_analyzer import ResponseAnalyzer
from security_analyzer.integrations.proxy.sequence import ReplaySequenceEngine
from security_analyzer.integrations.proxy.traffic_correlator import TrafficCorrelator

__all__ = [
    "HTTPExchange", "HTTPRequest", "HTTPResponse", "RequestEngine",
    "RequestMutator", "ResponseAnalyzer", "ReplayEngine", "TrafficCorrelator", "from_browser_exchange", "from_burp_exchange", "from_requests_response", "from_scanner_observation", "OpenAPIRequestPlanner", "analyze_allowed_methods", "ReplaySequenceEngine", "ParameterAnalyzer",
]
