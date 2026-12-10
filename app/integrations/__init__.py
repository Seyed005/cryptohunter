"""External security tool catalog, discovery, validation, and adapters."""

from app.integrations.discovery import WhichLookup, discover_tools
from app.integrations.masscan_adapter import (
    MASSCAN_CAPABILITIES,
    MasscanApprovalRequest,
    MasscanBrokerUnavailableError,
    MasscanExecutionPlan,
    build_masscan_plan,
    parse_masscan_ports,
)
from app.integrations.masscan_parser import parse_masscan_json
from app.integrations.masscan_authorization import (
    AuthorizationClaims,
    AuthorizationVerificationError,
    EngagementAuthorizationEngine,
    EngagementAuthorizationRecord,
    EngagementStatus,
    EngagementType,
    PortPermission,
    ValidatedEngagement,
)
from app.integrations.masscan_broker_protocol import (
    BrokerProtocolError,
    BrokerRequest,
    BrokerResponse,
    MasscanBrokerClient,
)
from app.integrations.nmap_adapter import (
    NMAP_PROFILES,
    NmapApprovalRequest,
    build_nmap_command,
    build_nmap_commands,
    run_nmap_scan,
)
from app.integrations.nmap_parser import parse_nmap_xml
from app.integrations.safety import (
    ApprovalRequiredError,
    CommandResult,
    OutputLimitExceededError,
    ScanCancelledError,
    ScanTimeoutError,
    UnsupportedPlatformError,
    ValidatedTarget,
    run_tool_command,
    validate_scan_target,
    verify_pinned_target,
)
from app.integrations.tool_catalog import TOOL_CATALOG, ToolSpec

__all__ = [
    "ApprovalRequiredError",
    "AuthorizationClaims",
    "AuthorizationVerificationError",
    "BrokerProtocolError",
    "BrokerRequest",
    "BrokerResponse",
    "CommandResult",
    "MASSCAN_CAPABILITIES",
    "MasscanApprovalRequest",
    "MasscanBrokerUnavailableError",
    "MasscanBrokerClient",
    "MasscanExecutionPlan",
    "NMAP_PROFILES",
    "NmapApprovalRequest",
    "OutputLimitExceededError",
    "EngagementAuthorizationEngine",
    "EngagementAuthorizationRecord",
    "EngagementStatus",
    "EngagementType",
    "PortPermission",
    "ScanCancelledError",
    "ScanTimeoutError",
    "TOOL_CATALOG",
    "ToolSpec",
    "ValidatedTarget",
    "ValidatedEngagement",
    "UnsupportedPlatformError",
    "WhichLookup",
    "build_nmap_command",
    "build_nmap_commands",
    "build_masscan_plan",
    "discover_tools",
    "parse_nmap_xml",
    "parse_masscan_json",
    "parse_masscan_ports",
    "run_nmap_scan",
    "run_tool_command",
    "validate_scan_target",
    "verify_pinned_target",
]
