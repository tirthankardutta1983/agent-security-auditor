"""
MITRE ATLAS Technique Mappings for AI Agent Security Audit
Based on MITRE ATLAS v4.5.2 - https://atlas.mitre.org
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional


@dataclass
class ATLASTechnique:
    id: str
    name: str
    tactic: str
    description: str
    keywords: List[str]
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    agent_relevance: List[str]  # which agent attributes trigger this
    subtechniques: List[str] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)


ATLAS_TECHNIQUES: List[ATLASTechnique] = [

    # === RECONNAISSANCE ===
    ATLASTechnique(
        id="AML.T0000",
        name="ML Model Access",
        tactic="Reconnaissance",
        description="Adversaries may seek to understand the capabilities of an ML model before attacking it. "
                    "This includes discovering model architecture, training data, and API behavior.",
        keywords=["model", "api", "endpoint", "access", "query", "inference"],
        severity="MEDIUM",
        agent_relevance=["external_api", "public_endpoint", "llm_backbone"],
        subtechniques=["AML.T0000.000", "AML.T0000.001", "AML.T0000.002"],
        mitigations=["Rate limiting", "API authentication", "Query monitoring"]
    ),
    ATLASTechnique(
        id="AML.T0001",
        name="Discover ML Artifacts",
        tactic="Reconnaissance",
        description="Adversaries may search for and collect artifacts about ML systems in the target environment, "
                    "including model files, training scripts, and configuration data.",
        keywords=["artifact", "model file", "training data", "config", "weights", "checkpoint"],
        severity="MEDIUM",
        agent_relevance=["file_system_access", "storage_access", "cloud_storage"],
        mitigations=["File system permissions", "Secrets management", "Artifact encryption"]
    ),

    # === RESOURCE DEVELOPMENT ===
    ATLASTechnique(
        id="AML.T0002",
        name="Acquire Public ML Artifacts",
        tactic="Resource Development",
        description="Adversaries may acquire artifacts related to the target ML system from public sources, "
                    "such as pre-trained models, datasets, or published research papers.",
        keywords=["open source", "public model", "pretrained", "huggingface", "github", "dataset"],
        severity="LOW",
        agent_relevance=["uses_public_model", "open_source_components"],
        mitigations=["Supply chain verification", "Model provenance tracking"]
    ),
    ATLASTechnique(
        id="AML.T0003",
        name="Poison Training Data",
        tactic="Resource Development",
        description="Adversaries may attempt to poison training data to cause a model to behave in a desired "
                    "way, either by inserting backdoors or by degrading model performance.",
        keywords=["training", "fine-tuning", "rlhf", "feedback", "user data", "retraining"],
        severity="HIGH",
        agent_relevance=["trains_on_user_data", "continuous_learning", "fine_tuning"],
        subtechniques=["AML.T0003.000", "AML.T0003.001"],
        mitigations=["Data validation", "Anomaly detection in training pipeline", "Data provenance tracking"]
    ),

    # === INITIAL ACCESS ===
    ATLASTechnique(
        id="AML.T0010",
        name="ML Supply Chain Compromise",
        tactic="Initial Access",
        description="Adversaries may compromise an ML supply chain to gain access to a target ML system, "
                    "by targeting vendors, open-source libraries, or pre-trained model providers.",
        keywords=["dependency", "library", "package", "pip", "npm", "third party", "vendor"],
        severity="HIGH",
        agent_relevance=["third_party_tools", "external_libraries", "llm_backbone", "plugin"],
        mitigations=["Dependency scanning", "Software bill of materials (SBOM)", "Vendor security assessment"]
    ),
    ATLASTechnique(
        id="AML.T0012",
        name="Valid Accounts",
        tactic="Initial Access",
        description="Adversaries may use valid credentials to access and interact with a target ML system, "
                    "including API keys, OAuth tokens, or user credentials.",
        keywords=["api key", "token", "credential", "oauth", "authentication", "session"],
        severity="HIGH",
        agent_relevance=["api_key_auth", "user_authentication", "oauth", "jwt"],
        mitigations=["MFA enforcement", "API key rotation", "Credential monitoring", "Zero-trust access"]
    ),
    ATLASTechnique(
        id="AML.T0049",
        name="Exploit Public-Facing Application",
        tactic="Initial Access",
        description="Adversaries may leverage weaknesses in a public-facing AI application to compromise "
                    "the underlying infrastructure or extract sensitive information.",
        keywords=["web", "api", "public", "internet", "endpoint", "rest", "graphql"],
        severity="HIGH",
        agent_relevance=["web_interface", "public_api", "user_facing"],
        mitigations=["Input validation", "WAF deployment", "Regular penetration testing"]
    ),

    # === EXECUTION ===
    ATLASTechnique(
        id="AML.T0011",
        name="User Execution",
        tactic="Execution",
        description="An adversary may rely upon specific actions by a user to facilitate the execution "
                    "of a malicious payload. This includes social engineering attacks targeting AI users.",
        keywords=["user", "social engineering", "phishing", "prompt", "input", "user interaction"],
        severity="MEDIUM",
        agent_relevance=["user_input", "natural_language", "chat"],
        mitigations=["User awareness training", "Input sanitization", "Output filtering"]
    ),
    ATLASTechnique(
        id="AML.T0043",
        name="Craft Adversarial Data",
        tactic="Execution",
        description="Adversaries may attempt to create adversarial data — inputs specifically designed to "
                    "cause an ML model to make incorrect predictions or behave unexpectedly.",
        keywords=["adversarial", "perturbation", "attack", "evasion", "bypass", "injection"],
        severity="HIGH",
        agent_relevance=["accepts_user_input", "image_processing", "nlp", "classification"],
        subtechniques=["AML.T0043.000", "AML.T0043.001", "AML.T0043.002"],
        mitigations=["Adversarial training", "Input preprocessing", "Ensemble methods"]
    ),

    # === PROMPT INJECTION (LLM-Specific) ===
    ATLASTechnique(
        id="AML.T0051",
        name="LLM Prompt Injection",
        tactic="Execution",
        description="Adversaries may craft malicious prompts to manipulate an LLM-based agent into "
                    "performing unintended actions, bypassing safety filters, or leaking sensitive information.",
        keywords=["prompt", "injection", "llm", "gpt", "claude", "gemini", "instruction", "jailbreak",
                  "system prompt", "context", "override", "ignore previous"],
        severity="CRITICAL",
        agent_relevance=["llm_backbone", "accepts_user_input", "agentic", "tool_calling"],
        subtechniques=["Direct Prompt Injection", "Indirect Prompt Injection", "Prompt Leaking"],
        mitigations=["Prompt hardening", "Output filtering", "Privilege separation",
                     "System prompt protection", "Input/output monitoring"]
    ),

    # === PERSISTENCE ===
    ATLASTechnique(
        id="AML.T0019",
        name="Backdoor ML Model",
        tactic="Persistence",
        description="Adversaries may insert a backdoor into an ML model, allowing them to control the "
                    "model's behavior at a later time by providing a specific trigger input.",
        keywords=["backdoor", "trojan", "trigger", "fine-tuning", "model weights"],
        severity="CRITICAL",
        agent_relevance=["trains_on_user_data", "continuous_learning", "uses_public_model"],
        mitigations=["Model integrity verification", "Backdoor detection tools", "Secure training pipelines"]
    ),

    # === PRIVILEGE ESCALATION ===
    ATLASTechnique(
        id="AML.T0050",
        name="LLM Plugin Compromise",
        tactic="Privilege Escalation",
        description="Adversaries may exploit vulnerabilities in LLM plugins or tools to escalate privileges, "
                    "access unauthorized resources, or perform actions outside the intended scope.",
        keywords=["plugin", "tool", "function calling", "tool use", "integration", "extension",
                  "tool_call", "function", "action", "capabilities"],
        severity="CRITICAL",
        agent_relevance=["tool_calling", "plugins", "function_calling", "external_integrations",
                         "code_execution", "web_browsing"],
        mitigations=["Least-privilege tool permissions", "Tool call auditing", "Sandboxing",
                     "Tool output validation", "Scope restriction"]
    ),
    ATLASTechnique(
        id="AML.T0054",
        name="Indirect Prompt Injection via Retrieved Content",
        tactic="Privilege Escalation",
        description="When an LLM agent retrieves external content (web pages, documents, emails), adversaries "
                    "may embed malicious instructions in that content to hijack agent behavior.",
        keywords=["rag", "retrieval", "web browsing", "document reading", "email", "calendar",
                  "internet access", "browse", "fetch", "scrape", "vector db"],
        severity="CRITICAL",
        agent_relevance=["web_browsing", "rag_retrieval", "email_access", "document_processing"],
        mitigations=["Content sanitization", "Privilege separation", "Human-in-the-loop for sensitive actions",
                     "Output sandboxing"]
    ),

    # === DEFENSE EVASION ===
    ATLASTechnique(
        id="AML.T0015",
        name="Evade ML Model",
        tactic="Defense Evasion",
        description="Adversaries may craft inputs to evade detection by a ML-based security system, "
                    "or to avoid triggering safety classifiers in a deployed model.",
        keywords=["evasion", "bypass", "safety", "filter", "classifier", "guardrail", "jailbreak"],
        severity="HIGH",
        agent_relevance=["safety_classifier", "content_filter", "guardrails"],
        subtechniques=["AML.T0015.000", "AML.T0015.001"],
        mitigations=["Robust safety classifiers", "Multi-layer defense", "Adversarial testing"]
    ),
    ATLASTechnique(
        id="AML.T0048",
        name="Compromise ML Model",
        tactic="Defense Evasion",
        description="Adversaries may compromise the integrity of a deployed ML model to cause it to "
                    "produce incorrect outputs or to enable persistent access.",
        keywords=["model compromise", "model integrity", "tampering", "weights", "model file"],
        severity="HIGH",
        agent_relevance=["model_storage", "cloud_deployment", "containerized"],
        mitigations=["Model integrity hashing", "Immutable infrastructure", "Runtime monitoring"]
    ),

    # === CREDENTIAL ACCESS ===
    ATLASTechnique(
        id="AML.T0035",
        name="ML Artifact Collection",
        tactic="Collection",
        description="Adversaries may collect ML artifacts such as model weights, training data, or "
                    "proprietary configurations to facilitate further attacks or for exfiltration.",
        keywords=["collect", "extract", "exfiltrate", "model theft", "data extraction", "weights"],
        severity="HIGH",
        agent_relevance=["stores_model_artifacts", "file_system_access", "cloud_storage"],
        mitigations=["DLP controls", "Access logging", "Encryption at rest"]
    ),

    # === EXFILTRATION ===
    ATLASTechnique(
        id="AML.T0024",
        name="Exfiltration via ML Inference API",
        tactic="Exfiltration",
        description="Adversaries may exfiltrate sensitive information by querying a target ML model "
                    "through its inference API, extracting training data or model parameters.",
        keywords=["exfiltration", "data leak", "inference", "api", "extraction", "membership inference"],
        severity="HIGH",
        agent_relevance=["public_api", "inference_endpoint", "external_api"],
        mitigations=["Rate limiting", "Output monitoring", "Differential privacy", "Query auditing"]
    ),
    ATLASTechnique(
        id="AML.T0040",
        name="ML Model Inversion Attack",
        tactic="Exfiltration",
        description="Adversaries may attempt to reconstruct training data from a machine learning model "
                    "by making many queries and analyzing the outputs.",
        keywords=["inversion", "reconstruction", "training data", "pii", "sensitive data", "privacy"],
        severity="HIGH",
        agent_relevance=["trained_on_sensitive_data", "public_inference", "user_data"],
        mitigations=["Differential privacy", "Query rate limiting", "Output perturbation"]
    ),

    # === IMPACT ===
    ATLASTechnique(
        id="AML.T0029",
        name="Denial of ML Service",
        tactic="Impact",
        description="Adversaries may disrupt the availability of an ML system by overwhelming it with "
                    "requests or by providing inputs that cause the system to behave incorrectly.",
        keywords=["denial of service", "dos", "ddos", "availability", "overload", "resource exhaustion"],
        severity="MEDIUM",
        agent_relevance=["public_api", "resource_intensive", "no_rate_limiting"],
        mitigations=["Rate limiting", "Resource quotas", "Circuit breakers", "Autoscaling"]
    ),
    ATLASTechnique(
        id="AML.T0031",
        name="Erode ML Model Integrity",
        tactic="Impact",
        description="Adversaries may attempt to degrade the performance of a production ML system over "
                    "time by introducing corrupted data into feedback or retraining pipelines.",
        keywords=["model drift", "data drift", "feedback loop", "retraining", "performance degradation"],
        severity="HIGH",
        agent_relevance=["continuous_learning", "feedback_loop", "rlhf", "trains_on_user_data"],
        mitigations=["Model performance monitoring", "Data validation", "Anomaly detection", "A/B testing"]
    ),
    ATLASTechnique(
        id="AML.T0047",
        name="Influence Operations via LLM",
        tactic="Impact",
        description="Adversaries may leverage LLM-based agents to conduct influence operations, including "
                    "generating disinformation, fake reviews, or manipulated content at scale.",
        keywords=["content generation", "disinformation", "fake", "manipulation", "social media",
                  "autonomous", "agentic", "batch processing"],
        severity="MEDIUM",
        agent_relevance=["content_generation", "autonomous_operation", "batch_processing", "social_media_access"],
        mitigations=["Content watermarking", "Rate limiting", "Usage monitoring", "Terms of service enforcement"]
    ),

    # === AGENTIC-SPECIFIC ===
    ATLASTechnique(
        id="AML.T0053",
        name="Agentic Task Hijacking",
        tactic="Execution",
        description="In multi-step agentic workflows, adversaries may inject malicious instructions "
                    "mid-task to redirect the agent toward unintended goals without user awareness.",
        keywords=["agentic", "multi-step", "autonomous", "task", "workflow", "pipeline", "planning",
                  "agent loop", "react", "chain of thought", "long-running"],
        severity="CRITICAL",
        agent_relevance=["agentic", "autonomous", "multi_step", "long_running_tasks"],
        mitigations=["Checkpoint validation", "Human-in-the-loop gates", "Task scope enforcement",
                     "Immutable task specifications"]
    ),
    ATLASTechnique(
        id="AML.T0055",
        name="Excessive Agency Exploitation",
        tactic="Privilege Escalation",
        description="When an AI agent is granted excessive permissions or capabilities, adversaries "
                    "may exploit this to perform actions far beyond the agent's intended purpose.",
        keywords=["permissions", "capabilities", "admin", "root", "unrestricted", "broad access",
                  "write access", "delete", "execute", "shell", "terminal", "code execution"],
        severity="CRITICAL",
        agent_relevance=["admin_permissions", "code_execution", "file_write", "database_write",
                         "shell_access", "broad_permissions"],
        mitigations=["Least-privilege principle", "Permission scoping", "Capability auditing",
                     "Approval gates for destructive actions"]
    ),
    ATLASTechnique(
        id="AML.T0056",
        name="Memory/Context Manipulation",
        tactic="Persistence",
        description="In agents with persistent memory or long contexts, adversaries may plant false "
                    "memories or manipulate the context window to influence future agent behavior.",
        keywords=["memory", "context", "vector db", "persistent", "long-term", "episodic",
                  "memory store", "context window", "history"],
        severity="HIGH",
        agent_relevance=["persistent_memory", "vector_database", "long_context", "episodic_memory"],
        mitigations=["Memory integrity validation", "Context sanitization", "Memory access controls",
                     "Periodic memory audits"]
    ),
    ATLASTechnique(
        id="AML.T0057",
        name="Multi-Agent Trust Exploitation",
        tactic="Lateral Movement",
        description="In multi-agent systems, a compromised sub-agent may be used to attack orchestrator "
                    "agents or peer agents by exploiting implicit trust relationships.",
        keywords=["multi-agent", "orchestrator", "sub-agent", "agent network", "agent to agent",
                  "swarm", "crew", "autogen", "langgraph"],
        severity="HIGH",
        agent_relevance=["multi_agent", "orchestrator", "sub_agents", "agent_network"],
        mitigations=["Agent identity verification", "Inter-agent message signing", "Trust boundary enforcement",
                     "Isolated agent sandboxes"]
    ),
]

# Tactic ordering for report display
TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Collection",
    "Exfiltration",
    "Impact",
    "Lateral Movement",
]

SEVERITY_WEIGHTS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1
}
