import pytest

from app.policy import PolicyError, plan_request, resource_visible, scope_allows


def test_scope_parsing():
    assert scope_allows("patient/*.read", "Condition", "s")
    assert scope_allows("patient/Condition.rs", "Condition", "r")
    assert not scope_allows("patient/Condition.r", "Condition", "s")
    assert not scope_allows("patient/Condition.read", "Observation", "r")
    assert not scope_allows("user/*.read", "Condition", "r")


def test_search_is_pinned_to_member():
    plan = plan_request("GET", "Observation", [("subject:Patient.name", "Bob"), ("code", "123")], "p1", "patient/*.read")
    assert plan.params == [("code", "123"), ("patient", "Patient/p1")]


def test_reference_types_pass_through():
    plan = plan_request("GET", "Practitioner", [("name", "Smith")], "p1", "patient/*.read")
    assert plan.params == [("name", "Smith")]


@pytest.mark.parametrize("path,status", [
    ("Patient/p2", 404), ("Patient/p2/$everything", 404), ("Group", 403), ("bad", 404), ("", 400)])
def test_refusals(path, status):
    with pytest.raises(PolicyError) as e:
        plan_request("GET", path, [], "p1", "patient/*.read")
    assert e.value.status == status


def test_visibility():
    assert resource_visible({"resourceType": "Condition", "subject": {"reference": "Patient/p1"}}, "p1")
    assert resource_visible({"resourceType": "Coverage", "beneficiary": {"reference": "http://x/fhir/Patient/p1/_history/2"}}, "p1")
    assert not resource_visible({"resourceType": "Condition", "subject": {"reference": "Patient/p10"}}, "p1")
    assert not resource_visible({"resourceType": "Condition"}, "p1")
    assert resource_visible({"resourceType": "Practitioner", "id": "x"}, "p1")
    assert not resource_visible({"resourceType": "Group", "id": "x"}, "p1")
