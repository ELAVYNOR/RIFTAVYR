"""Read-only cloud and infrastructure assessment integrations for RIFTAVYR."""


def run_server_dns_checks_with_cloud(ctx, stage_def):
    # Lazy import keeps the standalone egress-proxy process lightweight.
    from security_analyzer.integrations.cloud.stage import run_server_dns_checks_with_cloud as runner
    return runner(ctx, stage_def)


def run_dns_intelligence_validation(ctx, stage_def):
    from security_analyzer.integrations.cloud.stage import run_dns_intelligence_validation as runner
    return runner(ctx, stage_def)


def run_network_service_mapping(ctx, stage_def):
    from security_analyzer.integrations.cloud.stage import run_network_service_mapping as runner
    return runner(ctx, stage_def)


__all__ = ["run_server_dns_checks_with_cloud", "run_dns_intelligence_validation", "run_network_service_mapping"]
