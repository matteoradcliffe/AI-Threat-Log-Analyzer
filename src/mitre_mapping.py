"""Transparent mappings from local alert types to related ATT&CK techniques."""

from typing import TypedDict


class TechniqueMapping(TypedDict):
    """One cautious relationship between a detector and ATT&CK."""

    technique_id: str
    name: str
    source_url: str
    rationale: str
    relationship: str


_MAPPINGS: dict[str, tuple[TechniqueMapping, ...]] = {
    "ssh_brute_force": (
        {
            "technique_id": "T1110",
            "name": "Brute Force",
            "source_url": "https://attack.mitre.org/techniques/T1110/",
            "rationale": (
                "Repeated SSH failures from one source are consistent with "
                "credential guessing, but do not prove compromise."
            ),
            "relationship": "related",
        },
    ),
    "password_spraying": (
        {
            "technique_id": "T1110.003",
            "name": "Password Spraying",
            "source_url": "https://attack.mitre.org/techniques/T1110/003/",
            "rationale": (
                "Authentication attempts across multiple usernames resemble "
                "password-spraying behavior."
            ),
            "relationship": "related",
        },
    ),
    "successful_login_after_failures": (
        {
            "technique_id": "T1078",
            "name": "Valid Accounts",
            "source_url": "https://attack.mitre.org/techniques/T1078/",
            "rationale": (
                "A success after failures can involve valid credentials, but may "
                "also be an authorized user correcting a password."
            ),
            "relationship": "related",
        },
        {
            "technique_id": "T1110",
            "name": "Brute Force",
            "source_url": "https://attack.mitre.org/techniques/T1110/",
            "rationale": (
                "The preceding failures can be consistent with credential "
                "guessing; the alert alone cannot establish the cause."
            ),
            "relationship": "related",
        },
    ),
    "invalid_user_enumeration": (
        {
            "technique_id": "T1087",
            "name": "Account Discovery",
            "source_url": "https://attack.mitre.org/techniques/T1087/",
            "rationale": (
                "Multiple invalid usernames resemble account enumeration. T1087 "
                "often describes post-access discovery, so this is contextual, "
                "not a confirmed technique classification."
            ),
            "relationship": "related",
        },
    ),
}


def get_related_techniques(alert_type: str) -> list[TechniqueMapping]:
    """Return copies of the cautious technique mappings for one alert type."""
    return [dict(mapping) for mapping in _MAPPINGS.get(alert_type, ())]
