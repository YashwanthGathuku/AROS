from aros_research.agents.director import ResearchDirector
from aros_research.models.openai_compat import OpenAICompatConfig, OpenAICompatProvider
from aros_research.skills.catalog import SKILLS, skill_ids
from aros_research.skills.runtime import SkillCatalog
from pydantic import SecretStr


def test_all_required_skills_are_seeded() -> None:
    required = {
        "breadth_depth_context",
        "reachability_boundary_mapping",
        "trust_boundary_mapping",
        "source_to_sink",
        "sink_to_source",
        "assumption_attack",
        "parser_interpretation_disagreement",
        "representation_transformation_analysis",
        "hidden_component_inference",
        "fast_falsification",
        "differential_experiment",
        "negative_control_design",
        "anomaly_investigation",
        "primitive_composition",
        "attack_chain_reasoning",
        "patch_archaeology",
        "variant_analysis",
        "incomplete_fix_search",
        "discovery_cascade",
        "missed_bug_analysis",
    }
    assert required <= set(skill_ids())
    for skill in SKILLS:
        for key in (
            "id",
            "description",
            "applicability",
            "required_facts",
            "hypothesis_templates",
            "experiment_strategy",
            "negative_controls",
            "evidence_contract",
            "known_failure_modes",
            "relevant_pattern_families",
            "recommended_tool_categories",
            "estimated_cost_class",
            "safety_requirements",
            "provenance",
        ):
            assert key in skill


def test_methodology_cards_copy_skill_descriptions() -> None:
    catalog = SkillCatalog()
    cards = catalog.methodology_cards()
    assert len(cards) >= 20
    source = next(card for card in cards if card["id"] == "source_to_sink")
    skill = catalog.get("source_to_sink")
    assert source == {
        "id": "source_to_sink",
        "title": "source_to_sink",
        "skill_id": "source_to_sink",
        "notes": skill.description,
    }
    assert "verified" not in source
    assert "evidence_level" not in source


def test_json_skill_catalog_is_runtime_validated() -> None:
    catalog = SkillCatalog()
    ids = {skill.id for skill in catalog.all()}
    assert set(skill_ids()) <= ids
    assert len(ids) >= 20


def test_director_hypothesis_is_driven_by_skill_card() -> None:
    director = ResearchDirector()
    hypothesis = director.next_hypothesis(
        skill_id="assumption_attack",
        facts={"component", "trust_boundary"},
    )
    skill = director.skills.get("assumption_attack")
    assert hypothesis.claim == skill.hypothesis_templates[0]
    assert hypothesis.cheapest_experiment == skill.experiment_strategy
    assert hypothesis.extras["research_skill_id"] == "assumption_attack"
    assert hypothesis.extras["selection_reason"] == "named skill"
    assert hypothesis.extras["negative_controls"] == skill.negative_controls


def test_director_records_why_the_catalog_skill_was_selected() -> None:
    director = ResearchDirector()
    facts = {"component", "trust_boundary"}
    hypothesis = director.next_hypothesis(visibility="white_box", facts=facts)
    chosen = director.skills.select("white_box", facts)
    assert hypothesis.extras["research_skill_id"] == chosen.id
    assert (
        hypothesis.extras["selection_reason"]
        == "most required facts among applicable skills, then lowest skill id"
    )
    assert "evidence_level" not in hypothesis.extras


def test_api_key_is_redacted() -> None:
    cfg = OpenAICompatConfig(
        base_url="http://127.0.0.1:8080/v1",
        model="local",
        api_key=SecretStr("sk-secret"),
    )
    dumped = OpenAICompatProvider(cfg).redacted()
    assert dumped["api_key"] == "***"
    assert "sk-secret" not in str(dumped)
