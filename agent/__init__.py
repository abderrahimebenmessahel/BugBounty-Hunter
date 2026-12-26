# BugBounty-Hunter Agent Package

# Auto-register every vulnerability-analysis profile on package import.  Each
# profile is fail-closed: an evidence analyzer only supports a hypothesis when
# the recorded evidence carries its exact required markers, so registering a
# profile can never manufacture a finding.  Five of the seven implemented
# profiles (SSRF, CORS, path traversal, JWT session, excessive data exposure)
# were implemented and tested but never imported in production, so they were
# absent from the runtime registry and unreachable from the hunting CLI.
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401