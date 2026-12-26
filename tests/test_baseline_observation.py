"""Offline regression coverage for the non-authorizing baseline bridge."""
from __future__ import annotations

import unittest

from agent.baseline_observation import (
    BASELINE_OBSERVATION_KIND,
    BaselineObservationError,
    BaselineObservationMission,
    BaselineSecurityTestCaseValidator,
    ExactScopeAssetSelection,
    build_baseline_observation_mission,
    build_baseline_approval_packet, build_baseline_mission_package,
    project_baseline_controlled_request, BaselineApprovalState,
    build_baseline_security_test_case,
    create_baseline_observation_intent,
    scope_snapshot_fingerprint,
)
from agent.controlled_execution import ControlledOperationCategory
from agent.highvalue_planner import HighValueCandidate
from agent.operator_mission_selection import CandidateMission
from agent.security_test_case import (
    SecurityTestCase,
    SecurityTestCaseError,
    SecurityTestCaseOrigin,
    SecurityTestCaseValidator,
    TestCaseValidationStatus,
)
from agent.baseline_preflight_compatibility import (
    BaselineSubjectStatus, recognize_baseline_observation_subject,
)
from models.program import Platform, Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator


PROGRAM_ID = "13"
URL = "https://hackerone.com/mcp"
PATH = "/mcp"


def program13() -> Program:
    return Program(
        program_id=PROGRAM_ID,
        name="HackerOne",
        platform=Platform.HACKERONE,
        scope=Scope(
            program_id=PROGRAM_ID,
            source="HackerOne",
            notes="HackerOne program handle: security",
            allowed_types=[AssetType.OTHER],
            in_scope=[ScopeAsset(URL, AssetType.OTHER)],
        ),
    )


def validator(program: Program) -> ScopeValidator:
    result = ScopeValidator()
    result.load_scope(program.scope)
    return result


def selection(**changes) -> ExactScopeAssetSelection:
    data = {
        "program_id": PROGRAM_ID,
        "selected_scope_asset_value": URL,
        "selected_scope_asset_type": "other",
        "target_url": URL,
        "exact_path": PATH,
        "operator_selection_reference": "operator-selection-fixture-13-mcp",
        "selection_event_reference": "selection-event-fixture-13-mcp",
    }
    data.update(changes)
    return ExactScopeAssetSelection(**data)


def intent(program=None, selected=None, fingerprint=None):
    program = program or program13()
    return create_baseline_observation_intent(
        program, selected or selection(), validator(program),
        fingerprint if fingerprint is not None else scope_snapshot_fingerprint(program.scope),
    )


class TestBaselineObservationIntent(unittest.TestCase):
    def test_reference_fixture_is_deterministic_and_exact(self):
        first, second = intent(), intent()
        self.assertEqual(first.intent_id, second.intent_id)
        self.assertEqual(first.target_url, URL)
        self.assertEqual(first.exact_path, PATH)
        self.assertEqual(first.selected_scope_asset_value, URL)
        self.assertEqual(first.operation, ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK)
        self.assertEqual(first.observation_kind, BASELINE_OBSERVATION_KIND)
        self.assertFalse(first.execution_authorized)
        self.assertFalse(first.provenance.execution_authorized)

    def test_rejects_url_path_host_scheme_type_and_program_substitution(self):
        bad = (
            selection(target_url="https://hackerone.com/other", selected_scope_asset_value="https://hackerone.com/other", exact_path="/other"),
            selection(exact_path="/"),
            selection(target_url="https://other.example/mcp", selected_scope_asset_value="https://other.example/mcp"),
            selection(target_url="http://hackerone.com/mcp", selected_scope_asset_value="http://hackerone.com/mcp"),
            selection(selected_scope_asset_type="url"),
            selection(program_id="14"),
        )
        for item in bad:
            with self.subTest(item=item):
                with self.assertRaises(BaselineObservationError):
                    intent(selected=item)

    def test_rejects_stale_scope_or_missing_selection_references(self):
        with self.assertRaises(BaselineObservationError):
            intent(fingerprint="stale")
        for field in ("operator_selection_reference", "selection_event_reference"):
            with self.subTest(field=field), self.assertRaises(BaselineObservationError):
                intent(selected=selection(**{field: ""}))

    def test_rejects_unloaded_or_unauthorized_scope(self):
        program = program13()
        missing = ScopeValidator()
        with self.assertRaises(BaselineObservationError):
            create_baseline_observation_intent(program, selection(), missing, scope_snapshot_fingerprint(program.scope))
        program.scope.in_scope = []
        with self.assertRaises(BaselineObservationError):
            intent(program=program)

    def test_rejects_platform_source_inconsistency(self):
        program = program13()
        program.platform = Platform.BUGCROWD
        with self.assertRaises(BaselineObservationError):
            intent(program=program)


class TestBaselineSecurityTestCase(unittest.TestCase):
    def test_case_is_hypothesis_free_and_exact(self):
        baseline_intent = intent()
        test_case = build_baseline_security_test_case(baseline_intent)
        self.assertIsNone(test_case.hypothesis_id)
        self.assertEqual(test_case.case_origin, SecurityTestCaseOrigin.BASELINE_OBSERVATION)
        self.assertEqual(test_case.test_parameters, {"check_type": "http_get_evidence", "target_url": URL})
        self.assertEqual(test_case.authorized_scope_summary, URL)
        self.assertEqual(test_case.evidence_references[0].source_value, URL)
        self.assertEqual(BaselineSecurityTestCaseValidator.validate(test_case, baseline_intent), TestCaseValidationStatus.VALID)
        self.assertEqual(SecurityTestCaseValidator().validate(test_case, None), TestCaseValidationStatus.INVALID_MISSING_PROVENANCE)

    def test_vulnerability_origin_still_requires_a_hypothesis(self):
        with self.assertRaises(SecurityTestCaseError):
            SecurityTestCase("invalid-vulnerability", PROGRAM_ID, None)

    def test_case_rejects_all_execution_input_surfaces(self):
        baseline_intent = intent()
        case = build_baseline_security_test_case(baseline_intent)
        for key, value in (("payload", "x"), ("headers", {"X": "x"}), ("cookies", {"x": "y"}),
                           ("credentials", "x"), ("auth", "x"), ("follow_redirects", True),
                           ("parameter_binding", {"parameter_name": "x"})):
            with self.subTest(key=key):
                changed = dict(case.test_parameters)
                changed[key] = value
                serialized = case.to_dict()
                serialized["test_parameters"] = changed
                tampered = SecurityTestCase.from_dict(serialized)
                self.assertEqual(BaselineSecurityTestCaseValidator.validate(tampered, baseline_intent),
                                 TestCaseValidationStatus.INVALID_MISSING_PARAMETERS)


class TestBaselineObservationMission(unittest.TestCase):
    def test_projection_is_not_a_candidate_or_high_value_object(self):
        baseline_intent = intent()
        case = build_baseline_security_test_case(baseline_intent)
        mission = build_baseline_observation_mission(baseline_intent, case)
        self.assertIsInstance(mission, BaselineObservationMission)
        self.assertNotIsInstance(mission, CandidateMission)
        self.assertNotIsInstance(mission, HighValueCandidate)
        self.assertFalse(hasattr(mission, "capability"))
        self.assertFalse(mission.execution_authorized)
        self.assertEqual(mission.target_url, URL)
        self.assertEqual(mission.exact_path, PATH)
        self.assertEqual(mission.case_origin, SecurityTestCaseOrigin.BASELINE_OBSERVATION)

    def test_phase46_recognizes_exact_baseline_without_candidate_or_authority(self):
        program = program13(); baseline_intent = intent(program=program)
        case = build_baseline_security_test_case(baseline_intent)
        mission = build_baseline_observation_mission(baseline_intent, case)
        result = recognize_baseline_observation_subject(program, validator(program), baseline_intent, case, mission)
        self.assertIs(result.status, BaselineSubjectStatus.RECOGNIZED)
        self.assertFalse(result.execution_authorized)
        self.assertEqual(mission.target_url, URL); self.assertEqual(mission.exact_path, PATH)

    def test_phase46_rejects_stale_or_platform_or_path_binding(self):
        from dataclasses import replace
        program = program13(); baseline_intent = intent(program=program)
        case = build_baseline_security_test_case(baseline_intent)
        mission = build_baseline_observation_mission(baseline_intent, case)
        stale = replace(mission, scope_snapshot_fingerprint="stale")
        self.assertIs(recognize_baseline_observation_subject(program, validator(program), baseline_intent, case, stale).status,
                      BaselineSubjectStatus.BLOCKED)
        program.platform = Platform.BUGCROWD
        self.assertIs(recognize_baseline_observation_subject(program, validator(program), baseline_intent, case, mission).status,
                      BaselineSubjectStatus.BLOCKED)

    def test_non_authorizing_approval_package_and_projection_are_exact(self):
        baseline_intent=intent(); case=build_baseline_security_test_case(baseline_intent)
        mission=build_baseline_observation_mission(baseline_intent,case)
        packet=build_baseline_approval_packet(baseline_intent,case,mission)
        package=build_baseline_mission_package(baseline_intent,case,mission,packet)
        projection=project_baseline_controlled_request(package,baseline_intent,case)
        self.assertIs(packet.state,BaselineApprovalState.APPROVAL_REQUESTED)
        self.assertFalse(packet.execution_authorized); self.assertFalse(package.execution_authorized)
        self.assertFalse(projection.execution_authorized)
        self.assertEqual((projection.target_url,projection.exact_path,projection.method,projection.credential_policy),(URL,PATH,"GET","none"))
        from dataclasses import replace
        with self.assertRaises(BaselineObservationError):
            project_baseline_controlled_request(replace(package,target_url="https://other.example/mcp"),baseline_intent,case)


class TestBaselineStaticBoundary(unittest.TestCase):
    def test_module_has_no_network_or_execution_surface(self):
        import agent.baseline_observation as module
        source = open(module.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import httpx", "import socket", "subprocess",
                       "LiveAuthorization(", "ControlledExecutionGate(", "HttpGetEvidenceAdapter("):
            self.assertNotIn(banned, source)
