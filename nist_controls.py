"""
NIST AI Risk Management Framework (AI RMF) Control Mappings
Based on NIST AI RMF 1.0 - https://airc.nist.gov/
Maps ATLAS techniques to specific NIST AI RMF GOVERN, MAP, MEASURE, and MANAGE controls.
"""

from dataclasses import dataclass
from typing import List, Dict


@dataclass
class NISTControl:
    id: str
    function: str       # GOVERN, MAP, MEASURE, MANAGE
    category: str
    subcategory: str
    description: str
    implementation_guidance: List[str]
    addresses_techniques: List[str]  # ATLAS technique IDs


NIST_CONTROLS: List[NISTControl] = [

    # === GOVERN ===
    NISTControl(
        id="GOVERN-1.1",
        function="GOVERN",
        category="Policies, Processes, and Procedures",
        subcategory="Organizational Roles and Responsibilities",
        description="Organizational policies and practices are in place to enable AI risk management.",
        implementation_guidance=[
            "Assign a named AI security owner for each agent deployment",
            "Define escalation procedures for AI security incidents",
            "Establish an AI security review board for new agent capabilities",
            "Document accountability chains for AI agent actions",
        ],
        addresses_techniques=["AML.T0050", "AML.T0055", "AML.T0053"]
    ),
    NISTControl(
        id="GOVERN-1.4",
        function="GOVERN",
        category="Policies, Processes, and Procedures",
        subcategory="Organizational Commitment",
        description="Organizational teams are committed to AI risk and trustworthiness.",
        implementation_guidance=[
            "Include AI security in security awareness training",
            "Conduct red team exercises specifically targeting AI agents",
            "Establish bug bounty programs covering AI systems",
        ],
        addresses_techniques=["AML.T0011", "AML.T0015", "AML.T0043"]
    ),
    NISTControl(
        id="GOVERN-2.2",
        function="GOVERN",
        category="Accountability and Transparency",
        subcategory="Risk Accountability",
        description="Personnel and partners receive AI risk awareness and training.",
        implementation_guidance=[
            "Train developers on prompt injection and adversarial attack patterns",
            "Brief operators on social engineering attacks targeting AI systems",
            "Provide users with guidance on responsible AI agent use",
        ],
        addresses_techniques=["AML.T0051", "AML.T0011", "AML.T0043"]
    ),
    NISTControl(
        id="GOVERN-5.1",
        function="GOVERN",
        category="Organizational Culture",
        subcategory="AI Risk Culture",
        description="Organizational policies and practices reflect a commitment to AI risk.",
        implementation_guidance=[
            "Integrate AI security into software development lifecycle (SDLC)",
            "Require security review for all agent capability expansions",
            "Establish change management procedures for AI systems",
        ],
        addresses_techniques=["AML.T0003", "AML.T0019", "AML.T0048"]
    ),

    # === MAP ===
    NISTControl(
        id="MAP-1.1",
        function="MAP",
        category="Context Establishment",
        subcategory="Intended Purpose and Scope",
        description="Context is established for the AI risk assessment.",
        implementation_guidance=[
            "Document all intended use cases and prohibited use cases for the agent",
            "Define the agent's operational boundaries and capability scope",
            "Identify all stakeholders and their risk tolerances",
            "Map data flows including all agent inputs and outputs",
        ],
        addresses_techniques=["AML.T0055", "AML.T0053", "AML.T0047"]
    ),
    NISTControl(
        id="MAP-1.5",
        function="MAP",
        category="Context Establishment",
        subcategory="Organizational Risk Tolerance",
        description="Organizational risk tolerances are determined and communicated.",
        implementation_guidance=[
            "Define acceptable risk levels for each agent capability",
            "Establish hard stops for actions that exceed risk tolerance",
            "Implement human-in-the-loop for high-risk agent actions",
        ],
        addresses_techniques=["AML.T0050", "AML.T0055", "AML.T0053"]
    ),
    NISTControl(
        id="MAP-2.1",
        function="MAP",
        category="AI Risk Categorization",
        subcategory="Categorization",
        description="Scientific findings and organizational practices are applied in AI risk categorization.",
        implementation_guidance=[
            "Categorize agent risks using MITRE ATLAS taxonomy",
            "Assess potential for cascading failures in multi-agent systems",
            "Evaluate risks from third-party components and LLM providers",
        ],
        addresses_techniques=["AML.T0010", "AML.T0057", "AML.T0050"]
    ),
    NISTControl(
        id="MAP-3.3",
        function="MAP",
        category="AI Risk Identification",
        subcategory="Third-Party Risk",
        description="AI risks and benefits from third-party resources are identified.",
        implementation_guidance=[
            "Assess security posture of LLM providers (API security, data handling)",
            "Review all third-party plugins and integrations",
            "Maintain a software bill of materials (SBOM) for AI dependencies",
            "Evaluate supply chain risks from open-source model use",
        ],
        addresses_techniques=["AML.T0010", "AML.T0002", "AML.T0050"]
    ),
    NISTControl(
        id="MAP-5.1",
        function="MAP",
        category="AI Risk Identification",
        subcategory="Likelihood Assessment",
        description="Likelihood of AI risks is assessed.",
        implementation_guidance=[
            "Conduct threat modeling sessions with red team and security architects",
            "Analyze attack surface specific to agent tools and permissions",
            "Review historical AI attack data from public threat intel",
        ],
        addresses_techniques=["AML.T0051", "AML.T0054", "AML.T0043"]
    ),

    # === MEASURE ===
    NISTControl(
        id="MEASURE-1.1",
        function="MEASURE",
        category="Risk Measurement",
        subcategory="Risk Assessment Methods",
        description="Approaches and metrics for AI risk measurement are identified.",
        implementation_guidance=[
            "Define KPIs for agent security (anomalous tool calls/day, injection attempts, etc.)",
            "Establish baselines for normal agent behavior",
            "Implement automated scoring for prompt injection attempts",
        ],
        addresses_techniques=["AML.T0051", "AML.T0043", "AML.T0015"]
    ),
    NISTControl(
        id="MEASURE-2.2",
        function="MEASURE",
        category="AI Trustworthiness",
        subcategory="Security Testing",
        description="Scientific principles inform the development and use of AI risk measures.",
        implementation_guidance=[
            "Conduct adversarial red teaming against the deployed agent",
            "Run automated prompt injection test suites",
            "Perform regular penetration testing of agent APIs",
            "Test all tool integrations for privilege escalation vulnerabilities",
        ],
        addresses_techniques=["AML.T0051", "AML.T0043", "AML.T0050", "AML.T0055"]
    ),
    NISTControl(
        id="MEASURE-2.5",
        function="MEASURE",
        category="AI Trustworthiness",
        subcategory="Privacy",
        description="Privacy risks are identified and assessed.",
        implementation_guidance=[
            "Audit what PII the agent can access and transmit",
            "Implement data minimization in agent context windows",
            "Assess risks of model inversion and membership inference attacks",
            "Review logging practices for privacy compliance",
        ],
        addresses_techniques=["AML.T0040", "AML.T0024", "AML.T0035"]
    ),
    NISTControl(
        id="MEASURE-2.6",
        function="MEASURE",
        category="AI Trustworthiness",
        subcategory="Transparency and Explainability",
        description="AI system risk or benefit indicators are captured.",
        implementation_guidance=[
            "Log all agent tool calls with rationale",
            "Maintain audit trails of agent decisions",
            "Implement explainability for high-stakes agent actions",
        ],
        addresses_techniques=["AML.T0053", "AML.T0050", "AML.T0055"]
    ),
    NISTControl(
        id="MEASURE-2.8",
        function="MEASURE",
        category="AI Trustworthiness",
        subcategory="Integrity",
        description="Risks from AI system output are identified.",
        implementation_guidance=[
            "Monitor agent outputs for anomalies and policy violations",
            "Implement output validation before actions are executed",
            "Alert on unusual patterns of tool usage",
        ],
        addresses_techniques=["AML.T0019", "AML.T0031", "AML.T0047", "AML.T0048"]
    ),
    NISTControl(
        id="MEASURE-4.1",
        function="MEASURE",
        category="Risk Communication",
        subcategory="Risk Reporting",
        description="Approaches for communicating AI risks are established.",
        implementation_guidance=[
            "Produce regular AI security posture reports for leadership",
            "Establish incident reporting mechanisms for AI security events",
            "Communicate risk findings to development teams in actionable format",
        ],
        addresses_techniques=["AML.T0051", "AML.T0050", "AML.T0055"]
    ),

    # === MANAGE ===
    NISTControl(
        id="MANAGE-1.1",
        function="MANAGE",
        category="Risk Treatment",
        subcategory="Risk Response Plans",
        description="Risk response plans are documented and ready to be used.",
        implementation_guidance=[
            "Develop incident response playbooks for AI-specific attacks (prompt injection, model poisoning)",
            "Define rollback procedures for compromised agent deployments",
            "Establish kill-switch mechanisms to halt autonomous agent operations",
        ],
        addresses_techniques=["AML.T0051", "AML.T0019", "AML.T0053"]
    ),
    NISTControl(
        id="MANAGE-2.2",
        function="MANAGE",
        category="Risk Treatment",
        subcategory="Risk Monitoring",
        description="AI risk responses include treatment of affected AI systems.",
        implementation_guidance=[
            "Deploy real-time monitoring for agent tool calls and permissions usage",
            "Implement behavioral baselines and alert on deviations",
            "Set up automated throttling/blocking for anomalous agent behavior",
        ],
        addresses_techniques=["AML.T0029", "AML.T0031", "AML.T0050", "AML.T0057"]
    ),
    NISTControl(
        id="MANAGE-3.1",
        function="MANAGE",
        category="Risk Treatment",
        subcategory="Risk Prioritization",
        description="Responses to the AI risks deemed highest priority are developed and prepared.",
        implementation_guidance=[
            "Prioritize mitigations based on exploitability and impact scoring",
            "Apply CRITICAL and HIGH risk mitigations before production deployment",
            "Establish SLAs for remediation based on risk severity",
        ],
        addresses_techniques=["AML.T0051", "AML.T0055", "AML.T0050", "AML.T0053"]
    ),
    NISTControl(
        id="MANAGE-4.1",
        function="MANAGE",
        category="Risk Treatment",
        subcategory="Residual Risk",
        description="Post-deployment AI risk and benefit metrics are evaluated.",
        implementation_guidance=[
            "Continuously reassess risk posture as agent capabilities expand",
            "Conduct quarterly security reviews of deployed agents",
            "Track and trend security metrics over time",
            "Update threat model as new ATLAS techniques are published",
        ],
        addresses_techniques=["AML.T0000", "AML.T0001", "AML.T0048", "AML.T0031"]
    ),
]

# Build lookup by technique
CONTROLS_BY_TECHNIQUE: Dict[str, List[NISTControl]] = {}
for control in NIST_CONTROLS:
    for tech_id in control.addresses_techniques:
        if tech_id not in CONTROLS_BY_TECHNIQUE:
            CONTROLS_BY_TECHNIQUE[tech_id] = []
        CONTROLS_BY_TECHNIQUE[tech_id].append(control)

# NIST function colors for reporting
NIST_FUNCTION_COLORS = {
    "GOVERN": "#1a4f8a",
    "MAP": "#2e7d32",
    "MEASURE": "#e65100",
    "MANAGE": "#6a1b9a",
}
