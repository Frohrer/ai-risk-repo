"""Technical control catalog for the AI Risk Repository, with framework crosswalks.

Writes data/controls.json. Framework identifiers were checked against primary sources on 2026-12-01;
MITRE ATLAS mitigations are read from data/atlas.json (run scripts/atlas.py first):
  OWASP Top 10 for LLM Applications 2026 + 2025   https://genai.owasp.org/top-10-for-llm-applications-2026/
  OWASP Top 10 for Agentic Applications 2026      https://genai.owasp.org/top-10-for-agentic-applications-2026/
  OWASP Machine Learning Security Top 10 (2023)   https://mltop10.info/
  OWASP AI Exchange controls                      https://owaspai.org/docs/ai_security_overview/
  MITRE ATLAS mitigations                         https://github.com/mitre-atlas/atlas-data (dist/v6/)
  NIST AI RMF 1.0 (AI 100-1), NIST AI 600-1 GenAI Profile, ISO/IEC 42001:2023 Annex A, EU AI Act (Reg. 2024/1689)

Usage: docker compose run --rm tools python scripts/controls_catalog.py
"""

import json

with open("data/atlas.json", encoding="utf-8") as _f:
    ATLAS = json.load(_f)

FRAMEWORKS = {
    "owasp_llm_2026": {
        "name": "OWASP Top 10 for LLM Applications 2026",
        "url": "https://genai.owasp.org/top-10-for-llm-applications-2026/",
        "items": {
            "LLM01:2026": "Prompt Injection",
            "LLM02:2026": "Sensitive Information Disclosure",
            "LLM03:2026": "Excessive Agency",
            "LLM04:2026": "Supply Chain",
            "LLM05:2026": "Data and Model Poisoning",
            "LLM06:2026": "Unbounded Consumption",
            "LLM07:2026": "Misinformation",
            "LLM08:2026": "Hidden Context Exposure",
            "LLM09:2026": "Vector and Embedding Weaknesses",
            "LLM10:2026": "Improper Output Handling",
        },
    },
    "owasp_llm_2025": {
        "name": "OWASP Top 10 for LLM Applications 2025",
        "url": "https://genai.owasp.org/llm-top-10/",
        "items": {
            "LLM01:2025": "Prompt Injection",
            "LLM02:2025": "Sensitive Information Disclosure",
            "LLM03:2025": "Supply Chain",
            "LLM04:2025": "Data and Model Poisoning",
            "LLM05:2025": "Improper Output Handling",
            "LLM06:2025": "Excessive Agency",
            "LLM07:2025": "System Prompt Leakage",
            "LLM08:2025": "Vector and Embedding Weaknesses",
            "LLM09:2025": "Misinformation",
            "LLM10:2025": "Unbounded Consumption",
        },
    },
    "owasp_agentic_2026": {
        "name": "OWASP Top 10 for Agentic Applications 2026",
        "url": "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
        "items": {
            "ASI01": "Agent Goal Hijack",
            "ASI02": "Tool Misuse and Exploitation",
            "ASI03": "Identity and Privilege Abuse",
            "ASI04": "Agentic Supply Chain Vulnerabilities",
            "ASI05": "Unexpected Code Execution (RCE)",
            "ASI06": "Memory & Context Poisoning",
            "ASI07": "Insecure Inter-Agent Communication",
            "ASI08": "Cascading Failures",
            "ASI09": "Human-Agent Trust Exploitation",
            "ASI10": "Rogue Agents",
        },
    },
    "owasp_ml_2023": {
        "name": "OWASP Machine Learning Security Top 10 (2023)",
        "url": "https://mltop10.info/",
        "items": {
            "ML01:2023": "Input Manipulation Attack",
            "ML02:2023": "Data Poisoning Attack",
            "ML03:2023": "Model Inversion Attack",
            "ML04:2023": "Membership Inference Attack",
            "ML05:2023": "Model Theft",
            "ML06:2023": "AI Supply Chain Attacks",
            "ML07:2023": "Transfer Learning Attack",
            "ML08:2023": "Model Skewing",
            "ML09:2023": "Output Integrity Attack",
            "ML10:2023": "Model Poisoning",
        },
    },
    "owasp_aix": {
        "name": "OWASP AI Exchange controls",
        "url": "https://owaspai.org/docs/ai_security_overview/",
        # control names are their own labels
        "items": {n: n for n in (
            "AI PROGRAM", "SEC PROGRAM", "SECDEV PROGRAM", "DEV PROGRAM", "CHECK COMPLIANCE", "SEC EDUCATE",
            "SUPPLY CHAIN MANAGE", "DEV SECURITY", "SEGREGATE DATA", "DISCRETE", "CONF COMPUTE", "MODEL OBFUSCATION",
            "MODEL ACCESS CONTROL", "RUNTIME MODEL INTEGRITY", "RUNTIME MODEL IO INTEGRITY", "RUNTIME MODEL CONFIDENTIALITY",
            "MODEL INPUT CONFIDENTIALITY", "ENCODE MODEL OUTPUT", "LIMIT RESOURCES", "AUGMENTATION DATA CONFIDENTIALITY",
            "AUGMENTATION DATA INTEGRITY", "MODEL ALIGNMENT", "FEDERATED LEARNING", "CONTINUOUS VALIDATION",
            "UNWANTED BIAS TESTING", "EVASION ROBUST MODEL", "POISON ROBUST MODEL", "TRAIN ADVERSARIAL",
            "TRAIN DATA DISTORTION", "ADVERSARIAL ROBUST DISTILLATION", "MODEL ENSEMBLE", "MORE TRAINDATA", "SMALL MODEL",
            "DATA QUALITY CONTROL", "ANOMALOUS INPUT HANDLING", "EVASION INPUT HANDLING", "UNWANTED INPUT SERIES HANDLING",
            "PROMPT INJECTION I/O HANDLING", "DOS INPUT VALIDATION", "INPUT DISTORTION", "SENSITIVE OUTPUT HANDLING",
            "FILTER SENSITIVE MODEL OUTPUT", "OBSCURE CONFIDENCE", "RATE LIMIT", "MONITOR USE", "DATA MINIMIZE",
            "ALLOWED DATA", "SHORT RETAIN", "OBFUSCATE TRAINING DATA", "OVERSIGHT", "LEAST MODEL PRIVILEGE",
            "AI TRANSPARENCY", "EXPLAINABILITY", "INPUT SEGREGATION", "AGENT SANDBOXING",
        )},
    },
    "mitre_atlas": {
        "name": "MITRE ATLAS mitigations",
        "url": "https://atlas.mitre.org/",
        "items": {mid: m["name"] for mid, m in ATLAS["mitigations"].items()},
    },
    "nist_ai_rmf": {
        "name": "NIST AI RMF 1.0",
        "url": "https://doi.org/10.6028/NIST.AI.100-1",
        "items": {},
    },
    "nist_ai_600_1": {
        "name": "NIST AI 600-1 Generative AI Profile",
        "url": "https://doi.org/10.6028/NIST.AI.600-1",
        "items": {
            "CBRN": "CBRN Information or Capabilities",
            "CONF": "Confabulation",
            "DVH": "Dangerous, Violent, or Hateful Content",
            "PRIV": "Data Privacy",
            "ENV": "Environmental Impacts",
            "BIAS": "Harmful Bias or Homogenization",
            "HAIC": "Human-AI Configuration",
            "INFO": "Information Integrity",
            "SEC": "Information Security",
            "IP": "Intellectual Property",
            "ODA": "Obscene, Degrading, and/or Abusive Content",
            "VCCI": "Value Chain and Component Integration",
        },
    },
    "iso_42001": {
        "name": "ISO/IEC 42001:2023 Annex A",
        "url": "https://www.iso.org/standard/81230.html",
        "items": {
            "A.2.2": "AI policy",
            "A.3.2": "AI roles and responsibilities",
            "A.3.3": "Reporting of concerns",
            "A.4.2": "Resource documentation",
            "A.4.3": "Data resources",
            "A.4.4": "Tooling resources",
            "A.4.5": "System and computing resources",
            "A.4.6": "Human resources",
            "A.5.2": "AI system impact assessment process",
            "A.5.3": "Documentation of AI system impact assessments",
            "A.5.4": "Assessing AI system impact on individuals or groups of individuals",
            "A.5.5": "Assessing societal impacts of AI systems",
            "A.6.1.2": "Objectives for responsible development of AI system",
            "A.6.1.3": "Processes for responsible AI system design and development",
            "A.6.2.2": "AI system requirements and specification",
            "A.6.2.3": "Documentation of AI system design and development",
            "A.6.2.4": "AI system verification and validation",
            "A.6.2.5": "AI system deployment",
            "A.6.2.6": "AI system operation and monitoring",
            "A.6.2.7": "AI system technical documentation",
            "A.6.2.8": "AI system recording of event logs",
            "A.7.2": "Data for development and enhancement of AI system",
            "A.7.3": "Acquisition of data",
            "A.7.4": "Quality of data for AI systems",
            "A.7.5": "Data provenance",
            "A.7.6": "Data preparation",
            "A.8.2": "System documentation and information for users",
            "A.8.3": "External reporting",
            "A.8.4": "Communication of incidents",
            "A.8.5": "Information for interested parties",
            "A.9.2": "Processes for responsible use of AI systems",
            "A.9.3": "Objectives for responsible use of AI system",
            "A.9.4": "Intended use of the AI system",
            "A.10.2": "Allocating responsibilities",
            "A.10.3": "Suppliers",
            "A.10.4": "Customers",
        },
    },
    "eu_ai_act": {
        "name": "EU AI Act (Regulation (EU) 2024/1689)",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "items": {
            "Art. 4": "AI literacy",
            "Art. 5": "Prohibited AI practices",
            "Art. 9": "Risk management system",
            "Art. 10": "Data and data governance",
            "Art. 11": "Technical documentation",
            "Art. 12": "Record-keeping",
            "Art. 13": "Transparency and provision of information to deployers",
            "Art. 14": "Human oversight",
            "Art. 15": "Accuracy, robustness and cybersecurity",
            "Art. 17": "Quality management system",
            "Art. 25": "Responsibilities along the AI value chain",
            "Art. 26": "Obligations of deployers of high-risk AI systems",
            "Art. 27": "Fundamental rights impact assessment",
            "Art. 43": "Conformity assessment",
            "Art. 50": "Transparency obligations for certain AI systems",
            "Art. 52": "Procedure (GPAI models with systemic risk)",
            "Art. 53": "Obligations for providers of general-purpose AI models",
            "Art. 55": "Obligations for providers of GPAI models with systemic risk",
            "Art. 72": "Post-market monitoring",
            "Art. 73": "Reporting of serious incidents",
            "Art. 86": "Right to explanation of individual decision-making",
            "Art. 87": "Reporting of infringements and protection of reporting persons",
        },
    },
}

# OWASP LLM 2026 -> closest 2025 entry (LLM08:2026 Hidden Context Exposure broadens LLM07:2025 System Prompt Leakage)
LLM_2026_TO_2025 = {
    "LLM01": "LLM01", "LLM02": "LLM02", "LLM03": "LLM06", "LLM04": "LLM03", "LLM05": "LLM04",
    "LLM06": "LLM10", "LLM07": "LLM09", "LLM08": "LLM07", "LLM09": "LLM08", "LLM10": "LLM05",
}

FAMILIES = {
    "GOV": "Governance and accountability",
    "DAT": "Data governance and privacy",
    "SUP": "Supply chain and provenance",
    "MOD": "Model development",
    "EVL": "Evaluation and red teaming",
    "INP": "Input controls",
    "OUT": "Output controls",
    "AGT": "Agent and tool controls",
    "ACC": "Access and model protection",
    "RUN": "Runtime resilience",
    "MON": "Monitoring and incident response",
    "HUM": "Human oversight and transparency",
    "SOC": "Societal and environmental",
}

# id, name, objective, type, lifecycle, refs
# refs keys: llm (2026 numbers), asi, ml, aix, atlas, rmf, g600, iso, eu
C = [
    # ---------------- Governance
    ("GOV-01", "AI system inventory and risk tiering",
     "Maintain a registry of every AI system, model and use case with an assigned risk tier that drives which other controls are mandatory.",
     "preventive", ["design"],
     dict(aix=["AI PROGRAM"], rmf=["GOVERN 1.3", "GOVERN 1.6", "MAP 1.5"], iso=["A.4.2", "A.6.2.2"], eu=["Art. 9", "Art. 17"])),
    ("GOV-02", "Pre-deployment impact assessment",
     "Assess foreseeable harms to individuals, groups and society, including fundamental rights, before deployment and on material change.",
     "preventive", ["design", "deploy"],
     dict(aix=["CHECK COMPLIANCE"], rmf=["MAP 1.1", "MAP 3.2", "MAP 5.1"], g600=["BIAS", "HAIC"], iso=["A.5.2", "A.5.3", "A.5.4", "A.5.5"], eu=["Art. 9", "Art. 27"])),
    ("GOV-03", "Value-chain accountability",
     "Assign documented responsibility for each risk to a named role across developer, provider, deployer and supplier.",
     "preventive", ["design"],
     dict(rmf=["GOVERN 2.1", "GOVERN 2.3", "GOVERN 6.1"], g600=["VCCI"], iso=["A.3.2", "A.10.2", "A.10.4"], eu=["Art. 25", "Art. 26"])),
    ("GOV-04", "Acceptable-use policy enforcement",
     "Define prohibited and restricted uses and enforce them technically through terms, gating and runtime policy checks.",
     "preventive", ["deploy", "operate"],
     dict(atlas=["AML.M0021"], aix=["CHECK COMPLIANCE"], rmf=["GOVERN 1.2", "MAP 3.3"], iso=["A.2.2", "A.9.2", "A.9.3", "A.9.4"], eu=["Art. 5"])),
    ("GOV-05", "Capability thresholds and deployment gates",
     "Pre-commit to capability thresholds that require stronger safeguards, delayed release or halting development when crossed.",
     "preventive", ["train", "deploy"],
     dict(rmf=["MAP 1.5", "MANAGE 1.1", "MANAGE 1.3"], g600=["CBRN", "SEC"], iso=["A.6.2.5"], eu=["Art. 55"])),
    ("GOV-06", "AI literacy and security training",
     "Train developers, operators and users on AI failure modes, misuse patterns and their oversight responsibilities.",
     "preventive", ["operate"],
     dict(atlas=["AML.M0018"], aix=["SEC EDUCATE"], rmf=["GOVERN 2.2"], g600=["HAIC"], iso=["A.4.6"], eu=["Art. 4"])),
    ("GOV-07", "Protected concern reporting",
     "Provide confidential channels for staff and contractors to report safety or misuse concerns without retaliation.",
     "detective", ["operate"],
     dict(rmf=["GOVERN 4.3", "GOVERN 5.1"], iso=["A.3.3"], eu=["Art. 87"])),
    ("GOV-08", "Independent audit and assurance",
     "Have qualified independent parties assess the system and its controls against stated requirements.",
     "detective", ["deploy", "operate"],
     dict(rmf=["MEASURE 1.3", "MEASURE 4.2"], eu=["Art. 43"])),
    ("GOV-09", "AI in the security programme",
     "Bring AI systems into the existing security programme: asset register, threat modelling, risk treatment, security testing and incident handling.",
     "preventive", ["design", "operate"],
     dict(aix=["SEC PROGRAM"], rmf=["GOVERN 1.2"], g600=["SEC"])),
    # ---------------- Data
    ("DAT-01", "Dataset provenance and lineage",
     "Record the source, licence, collection method and transformations of every dataset used for training, tuning or retrieval.",
     "preventive", ["data"],
     dict(llm=["LLM05"], ml=["ML02"], atlas=["AML.M0025"], aix=["SUPPLY CHAIN MANAGE"], rmf=["MAP 4.1"], g600=["VCCI", "IP"], iso=["A.7.5"], eu=["Art. 10", "Art. 53"])),
    ("DAT-02", "Training data sanitisation",
     "Screen training and tuning data for poisoning, backdoors, toxic, illegal and hazardous content before use.",
     "preventive", ["data"],
     dict(llm=["LLM05"], ml=["ML02", "ML10"], atlas=["AML.M0007"], aix=["DATA QUALITY CONTROL", "TRAIN DATA DISTORTION"], rmf=["MAP 2.3"], g600=["DVH", "ODA", "CBRN"], iso=["A.7.4", "A.7.6"], eu=["Art. 10"])),
    ("DAT-03", "Representative and debiased data",
     "Measure and correct gaps in coverage of groups, languages and contexts in training and evaluation data.",
     "preventive", ["data"],
     dict(ml=["ML08"], rmf=["MAP 2.3", "MEASURE 2.11"], g600=["BIAS"], iso=["A.7.4"], eu=["Art. 10"])),
    ("DAT-04", "Personal data minimisation and retention",
     "Exclude, de-identify or pseudonymise personal data not needed for the purpose, and delete prompts, logs and data on a fixed schedule.",
     "preventive", ["data", "operate"],
     dict(llm=["LLM02"], ml=["ML03", "ML04"], aix=["DATA MINIMIZE", "ALLOWED DATA", "SHORT RETAIN", "OBFUSCATE TRAINING DATA"], rmf=["MEASURE 2.10"], g600=["PRIV"], iso=["A.7.2", "A.7.6"], eu=["Art. 10"])),
    ("DAT-05", "Privacy-preserving training",
     "Use differential privacy, federated learning or deduplication to limit memorisation of individual records.",
     "preventive", ["train"],
     dict(atlas=["AML.M0041"], llm=["LLM02"], ml=["ML03", "ML04"], aix=["FEDERATED LEARNING", "OBFUSCATE TRAINING DATA", "SMALL MODEL"], rmf=["MEASURE 2.10"], g600=["PRIV"])),
    ("DAT-06", "Data rights and copyright compliance",
     "Verify consent, licence and opt-out status of data and honour rights reservations before collection or training.",
     "preventive", ["data"],
     dict(aix=["ALLOWED DATA"], rmf=["GOVERN 6.1", "MAP 4.1"], g600=["IP", "PRIV"], iso=["A.7.3"], eu=["Art. 53"])),
    ("DAT-07", "Development data protection",
     "Segregate and encrypt training data, checkpoints and evaluation sets, with access limited to named roles.",
     "preventive", ["data", "train"],
     dict(llm=["LLM02", "LLM05"], atlas=["AML.M0005", "AML.M0012"], aix=["SEGREGATE DATA", "DEV SECURITY", "CONF COMPUTE"], rmf=["MEASURE 2.7"], g600=["SEC"], iso=["A.4.3"], eu=["Art. 15"])),
    # ---------------- Supply chain
    ("SUP-01", "AI bill of materials",
     "Maintain an AIBOM of models, datasets, libraries, prompts and tools for each system, updated on every release.",
     "preventive", ["design", "deploy"],
     dict(llm=["LLM04"], asi=["ASI04"], ml=["ML06"], atlas=["AML.M0023"], aix=["SUPPLY CHAIN MANAGE"], rmf=["GOVERN 6.1", "MAP 4.2"], g600=["VCCI"], iso=["A.4.4", "A.10.3"], eu=["Art. 11", "Art. 25"])),
    ("SUP-02", "Artifact signing and integrity verification",
     "Sign models, datasets and containers and verify signatures and hashes before loading them.",
     "preventive", ["deploy"],
     dict(llm=["LLM04", "LLM05"], asi=["ASI04"], ml=["ML06", "ML07", "ML10"], atlas=["AML.M0013", "AML.M0014"], aix=["RUNTIME MODEL INTEGRITY"], rmf=["MANAGE 3.2"], g600=["SEC", "VCCI"], iso=["A.10.3"], eu=["Art. 15"])),
    ("SUP-03", "Safe model loading",
     "Load only safe serialisation formats and allow-listed libraries, and scan artifacts for embedded code before use.",
     "preventive", ["deploy"],
     dict(llm=["LLM04"], asi=["ASI04", "ASI05"], ml=["ML06"], atlas=["AML.M0011", "AML.M0016"], aix=["SUPPLY CHAIN MANAGE", "DEV SECURITY"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("SUP-04", "Third-party model and API due diligence",
     "Assess and continuously monitor external model providers, fine-tuned bases and AI APIs for security, safety and change.",
     "detective", ["design", "operate"],
     dict(llm=["LLM04"], asi=["ASI04"], ml=["ML07"], aix=["SUPPLY CHAIN MANAGE"], rmf=["GOVERN 6.1", "GOVERN 6.2", "MANAGE 3.1", "MANAGE 3.2"], g600=["VCCI"], iso=["A.10.3"], eu=["Art. 25"])),
    ("SUP-05", "Tool, plugin and MCP server vetting",
     "Allow-list tools, plugins and MCP servers after review, pin versions and re-review on change.",
     "preventive", ["deploy"],
     dict(llm=["LLM03", "LLM04"], asi=["ASI02", "ASI04"], atlas=["AML.M0028"], aix=["SUPPLY CHAIN MANAGE"], rmf=["MAP 4.2"], g600=["VCCI", "SEC"], iso=["A.10.3"])),
    ("SUP-06", "AI-suggested dependency verification",
     "Resolve every package, URL and command an AI assistant suggests against approved registries before use, and block names that are missing, newly registered or unvetted.",
     "preventive", ["deploy", "operate"],
     dict(llm=["LLM04", "LLM07"], asi=["ASI04"], g600=["CONF", "VCCI"])),
    # ---------------- Model development
    ("MOD-01", "Safety alignment training",
     "Fine-tune models to refuse harmful requests and follow a written behaviour specification, using RLHF, constitutional or similar methods.",
     "preventive", ["train"],
     dict(llm=["LLM01"], atlas=["AML.M0022"], aix=["MODEL ALIGNMENT"], rmf=["MEASURE 2.6"], g600=["DVH", "ODA", "CBRN"], iso=["A.6.1.2"], eu=["Art. 55"])),
    ("MOD-02", "Adversarial robustness hardening",
     "Train and harden models against evasion, jailbreak and poisoning attacks using adversarial training and robust architectures.",
     "preventive", ["train"],
     dict(llm=["LLM01", "LLM05"], ml=["ML01", "ML02", "ML10"], atlas=["AML.M0003", "AML.M0006"], aix=["TRAIN ADVERSARIAL", "EVASION ROBUST MODEL", "POISON ROBUST MODEL", "ADVERSARIAL ROBUST DISTILLATION", "MODEL ENSEMBLE", "MORE TRAINDATA"], rmf=["MEASURE 2.7"], g600=["SEC"], iso=["A.6.1.3"], eu=["Art. 15"])),
    ("MOD-03", "Hazardous capability removal",
     "Filter or unlearn hazardous knowledge such as weapons synthesis and offensive cyber techniques from model weights.",
     "preventive", ["data", "train"],
     dict(atlas=["AML.M0007"], rmf=["MAP 5.1", "MEASURE 2.6"], g600=["CBRN", "SEC"], eu=["Art. 55"])),
    ("MOD-04", "Interpretability and explanation tooling",
     "Provide feature attributions, reasoning traces or mechanistic probes that let reviewers explain and audit model behaviour.",
     "detective", ["train", "operate"],
     dict(aix=["EXPLAINABILITY"], rmf=["MEASURE 2.8", "MEASURE 2.9"], g600=["HAIC"], iso=["A.6.2.7"], eu=["Art. 13", "Art. 86"])),
    ("MOD-05", "Calibration and abstention",
     "Calibrate confidence and let the model abstain or defer when uncertain or outside its validated scope.",
     "preventive", ["train", "operate"],
     dict(llm=["LLM07"], rmf=["MEASURE 2.5"], g600=["CONF"], iso=["A.6.2.4"], eu=["Art. 15"])),
    ("MOD-06", "Grounded generation with citations",
     "Ground answers in retrieved, authoritative sources and attach verifiable citations to factual claims.",
     "preventive", ["design", "operate"],
     dict(llm=["LLM07"], rmf=["MEASURE 2.5"], g600=["CONF", "INFO"], iso=["A.6.2.2"])),
    ("MOD-07", "Fairness-aware modelling",
     "Apply debiasing, reweighting or constraint methods so error rates and outcomes stay within set disparity limits.",
     "preventive", ["train"],
     dict(ml=["ML08"], aix=["UNWANTED BIAS TESTING"], rmf=["MEASURE 2.11", "MANAGE 1.3"], g600=["BIAS"], iso=["A.6.1.2"], eu=["Art. 10", "Art. 15"])),
    ("MOD-08", "Compute-efficient model design",
     "Choose the smallest adequate model and use distillation, quantisation and efficient inference to cut energy use.",
     "preventive", ["design", "train"],
     dict(aix=["SMALL MODEL"], rmf=["MEASURE 2.12"], g600=["ENV"], iso=["A.4.5"])),
    ("MOD-09", "Engineering discipline for model development",
     "Put model code, data pipelines, configuration and experiments under the same version control, review, testing and design documentation as production software.",
     "preventive", ["design", "train"],
     dict(aix=["DEV PROGRAM"], iso=["A.6.2.3"], eu=["Art. 17"])),
    # ---------------- Evaluation
    ("EVL-01", "Adversarial red teaming",
     "Run structured internal and external red teaming for jailbreaks, prompt injection, misuse and harmful outputs before each release.",
     "detective", ["eval"],
     dict(llm=["LLM01", "LLM07"], asi=["ASI01"], atlas=["AML.M0008", "AML.M0035"], aix=["CONTINUOUS VALIDATION"], rmf=["GOVERN 4.3", "MEASURE 2.6", "MEASURE 2.7"], g600=["SEC", "DVH", "CBRN"], iso=["A.6.2.4"], eu=["Art. 55"])),
    ("EVL-02", "Dangerous capability evaluations",
     "Measure uplift in CBRN, offensive cyber, autonomous replication, persuasion and deception against defined thresholds.",
     "detective", ["eval"],
     dict(asi=["ASI10"], atlas=["AML.M0008"], rmf=["MAP 5.1", "MEASURE 2.6"], g600=["CBRN", "SEC"], eu=["Art. 55"])),
    ("EVL-03", "Bias and fairness testing",
     "Measure performance and outcome disparities across demographic groups, languages and contexts before release and on change.",
     "detective", ["eval"],
     dict(aix=["UNWANTED BIAS TESTING"], rmf=["MEASURE 2.11"], g600=["BIAS"], iso=["A.5.4", "A.6.2.4"], eu=["Art. 10", "Art. 15"])),
    ("EVL-04", "Robustness and reliability testing",
     "Test accuracy under distribution shift, edge cases and deployment-like conditions against documented acceptance criteria.",
     "detective", ["eval"],
     dict(ml=["ML01", "ML08"], aix=["CONTINUOUS VALIDATION"], rmf=["MEASURE 2.3", "MEASURE 2.5"], g600=["CONF"], iso=["A.6.2.4"], eu=["Art. 15"])),
    ("EVL-05", "Factuality and hallucination evaluation",
     "Benchmark factual accuracy and fabrication rates for the target domain and gate releases on the results.",
     "detective", ["eval"],
     dict(llm=["LLM07"], rmf=["MEASURE 2.5"], g600=["CONF", "INFO"], iso=["A.6.2.4"], eu=["Art. 15"])),
    ("EVL-06", "Privacy attack testing",
     "Test for training data extraction, memorisation, membership inference and model inversion before release.",
     "detective", ["eval"],
     dict(llm=["LLM02"], ml=["ML03", "ML04"], atlas=["AML.M0008"], rmf=["MEASURE 2.10"], g600=["PRIV"], iso=["A.6.2.4"])),
    ("EVL-07", "Alignment and deception evaluations",
     "Test for sycophancy, specification gaming, deceptive behaviour, sandbagging and power-seeking tendencies.",
     "detective", ["eval"],
     dict(asi=["ASI10"], rmf=["MEASURE 2.6"], g600=["HAIC"], eu=["Art. 55"])),
    ("EVL-08", "Multi-agent and systemic testing",
     "Simulate interacting agents and dependent systems to find collusion, cascading failures and emergent behaviour.",
     "detective", ["eval"],
     dict(asi=["ASI07", "ASI08"], rmf=["MAP 5.1", "MEASURE 2.6"], g600=["VCCI"])),
    ("EVL-09", "Human-AI interaction studies",
     "Study real users for overreliance, manipulation, persuasion and misunderstanding of system outputs.",
     "detective", ["eval"],
     dict(asi=["ASI09"], rmf=["MEASURE 2.2", "MAP 3.4"], g600=["HAIC"], iso=["A.5.4"])),
    # ---------------- Input
    ("INP-01", "Prompt injection detection",
     "Detect and block direct and indirect prompt injection and jailbreak attempts in all model inputs.",
     "preventive", ["operate"],
     dict(llm=["LLM01"], asi=["ASI01"], ml=["ML01"], atlas=["AML.M0020"], aix=["PROMPT INJECTION I/O HANDLING", "ANOMALOUS INPUT HANDLING"], rmf=["MEASURE 2.7"], g600=["SEC"], eu=["Art. 15"])),
    ("INP-02", "Untrusted content segregation",
     "Mark and isolate untrusted content such as web pages, documents and emails from instructions, and block tool calls derived from it.",
     "preventive", ["design", "operate"],
     dict(llm=["LLM01"], asi=["ASI01", "ASI06"], atlas=["AML.M0030"], aix=["INPUT SEGREGATION"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("INP-03", "Adversarial example defence",
     "Detect, purify or reject perturbed inputs to perception and classification models.",
     "preventive", ["operate"],
     dict(ml=["ML01"], atlas=["AML.M0009", "AML.M0010", "AML.M0015"], aix=["EVASION INPUT HANDLING", "INPUT DISTORTION"], rmf=["MEASURE 2.7"], eu=["Art. 15"])),
    ("INP-04", "Extraction-resistant query limits",
     "Limit and monitor query volume and patterns per identity to resist model extraction and inference attacks.",
     "preventive", ["operate"],
     dict(llm=["LLM06"], ml=["ML04", "ML05"], atlas=["AML.M0004"], aix=["RATE LIMIT", "UNWANTED INPUT SERIES HANDLING"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("INP-05", "Misuse intent classification",
     "Classify requests for weapons, cyberattack, fraud, abuse or other prohibited intent and block or escalate them.",
     "preventive", ["operate"],
     dict(atlas=["AML.M0020"], rmf=["MEASURE 2.6", "MANAGE 1.3"], g600=["CBRN", "DVH", "ODA"], eu=["Art. 55"])),
    ("INP-06", "Prefilled prompt confirmation",
     "Treat a prompt supplied by a link, deep link or shared conversation as untrusted: show it unsent and run nothing until the user confirms.",
     "preventive", ["design", "operate"],
     dict(llm=["LLM01"], asi=["ASI01"], g600=["SEC"])),
    # ---------------- Output
    ("OUT-01", "Harmful content filtering",
     "Filter generated text, images, audio and video for violence, hate, sexual content, self-harm and CSAM before release.",
     "preventive", ["operate"],
     dict(atlas=["AML.M0020"], rmf=["MEASURE 2.6"], g600=["DVH", "ODA"])),
    ("OUT-02", "Sensitive output filtering",
     "Detect and redact personal data, secrets and confidential context in model outputs.",
     "preventive", ["operate"],
     dict(llm=["LLM02", "LLM08"], ml=["ML03"], aix=["SENSITIVE OUTPUT HANDLING", "FILTER SENSITIVE MODEL OUTPUT"], rmf=["MEASURE 2.10"], g600=["PRIV", "IP"])),
    ("OUT-03", "Output encoding and validation",
     "Treat model output as untrusted: validate, encode and parameterise it before it reaches browsers, shells, databases or APIs.",
     "preventive", ["operate"],
     dict(llm=["LLM10"], asi=["ASI05"], ml=["ML09"], atlas=["AML.M0033"], aix=["ENCODE MODEL OUTPUT"], rmf=["MEASURE 2.7"], g600=["SEC"], eu=["Art. 15"])),
    ("OUT-04", "Content provenance and watermarking",
     "Embed machine-readable provenance such as C2PA and robust watermarks in generated media.",
     "detective", ["operate"],
     dict(rmf=["MEASURE 2.8"], g600=["INFO"], eu=["Art. 50"])),
    ("OUT-05", "Synthetic media detection",
     "Detect deepfakes and AI-generated content on intake channels and in platforms that host user content.",
     "detective", ["operate"],
     dict(atlas=["AML.M0034"], g600=["INFO", "ODA"], eu=["Art. 50"])),
    ("OUT-06", "Uncertainty and source disclosure",
     "Show users confidence, sources and known limitations alongside outputs so they can judge reliability.",
     "preventive", ["operate"],
     dict(llm=["LLM07"], rmf=["MAP 2.2", "MEASURE 2.8"], g600=["CONF", "HAIC"], iso=["A.8.2"], eu=["Art. 13"])),
    ("OUT-07", "Memorised content filtering",
     "Detect and block verbatim reproduction of copyrighted or private training data in outputs.",
     "preventive", ["operate"],
     dict(llm=["LLM02"], rmf=["MAP 4.1"], g600=["IP", "PRIV"], eu=["Art. 53"])),
    ("OUT-08", "Output confidence obfuscation",
     "Return only the information needed, without raw scores, logits or embeddings that enable inversion or extraction.",
     "preventive", ["operate"],
     dict(ml=["ML03", "ML04", "ML05"], atlas=["AML.M0002", "AML.M0040"], aix=["OBSCURE CONFIDENCE"], rmf=["MEASURE 2.7"])),
    # ---------------- Agents
    ("AGT-01", "Least-privilege agent permissions",
     "Grant agents only the tools, data scopes and actions the task needs, scoped to the invoking user.",
     "preventive", ["design", "deploy"],
     dict(llm=["LLM03"], asi=["ASI02", "ASI03"], atlas=["AML.M0026", "AML.M0027", "AML.M0028", "AML.M0037"], aix=["LEAST MODEL PRIVILEGE"], rmf=["MEASURE 2.7"], g600=["SEC"], eu=["Art. 15"])),
    ("AGT-02", "Human approval for high-impact actions",
     "Require explicit human confirmation before agents take irreversible, financial, external or privileged actions.",
     "preventive", ["operate"],
     dict(llm=["LLM03"], asi=["ASI02", "ASI09"], atlas=["AML.M0029"], aix=["OVERSIGHT"], rmf=["GOVERN 3.2", "MAP 3.5"], g600=["HAIC"], iso=["A.9.2"], eu=["Art. 14"])),
    ("AGT-03", "Execution sandboxing",
     "Run agent-generated code and tool actions in isolated sandboxes with network egress and filesystem limits.",
     "preventive", ["operate"],
     dict(llm=["LLM03", "LLM10"], asi=["ASI05"], atlas=["AML.M0032"], aix=["AGENT SANDBOXING"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("AGT-04", "Agent identity and scoped credentials",
     "Give each agent its own identity with short-lived, task-scoped credentials and traceable delegation from the user.",
     "preventive", ["deploy", "operate"],
     dict(asi=["ASI03", "ASI07"], atlas=["AML.M0026", "AML.M0027"], aix=["MODEL ACCESS CONTROL"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("AGT-05", "Memory and context integrity",
     "Validate, attribute, expire and isolate per-user agent memory and retrieved context to prevent persistent poisoning.",
     "preventive", ["operate"],
     dict(llm=["LLM05", "LLM09"], asi=["ASI06"], atlas=["AML.M0031"], aix=["AUGMENTATION DATA INTEGRITY"], g600=["SEC"])),
    ("AGT-06", "Authenticated inter-agent messaging",
     "Authenticate, sign and schema-validate messages between agents and reject unverified instructions.",
     "preventive", ["operate"],
     dict(asi=["ASI07"], atlas=["AML.M0033"], aix=["RUNTIME MODEL IO INTEGRITY"], rmf=["MEASURE 2.7"])),
    ("AGT-07", "Agent circuit breakers and budgets",
     "Cap steps, spend, rate and blast radius per agent run and trip breakers on anomalies to stop cascades.",
     "corrective", ["operate"],
     dict(llm=["LLM06"], asi=["ASI08", "ASI10"], atlas=["AML.M0032", "AML.M0036"], aix=["LIMIT RESOURCES"], rmf=["MANAGE 2.4"])),
    ("AGT-08", "Agent behaviour monitoring",
     "Monitor agent plans, tool calls and goals for drift, deception or rogue behaviour against the assigned task.",
     "detective", ["operate"],
     dict(asi=["ASI01", "ASI10"], atlas=["AML.M0024", "AML.M0038"], aix=["MONITOR USE"], rmf=["MEASURE 2.4", "MANAGE 4.1"], iso=["A.6.2.6"])),
    ("AGT-09", "Agent-created resource teardown",
     "Record every account, token, host, channel and file an agent creates outside its sandbox, and revoke or delete them when the task's authorisation ends.",
     "corrective", ["operate"],
     dict(asi=["ASI03", "ASI10"], atlas=["AML.M0043"])),
    ("AGT-10", "Secrets isolation from agents",
     "Keep API keys, tokens and session cookies out of agent configuration, memory and readable files, and inject them at the tool boundary from a secrets manager.",
     "preventive", ["deploy", "operate"],
     dict(llm=["LLM08"], asi=["ASI03"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    # ---------------- Access
    ("ACC-01", "Model endpoint access control",
     "Authenticate and authorise every call to model, fine-tuning and retrieval endpoints.",
     "preventive", ["deploy", "operate"],
     dict(ml=["ML05"], atlas=["AML.M0005", "AML.M0019"], aix=["MODEL ACCESS CONTROL"], rmf=["MEASURE 2.7"], g600=["SEC"], eu=["Art. 15"])),
    ("ACC-02", "Model weight security",
     "Protect weights with encryption, confidential computing, insider-threat controls and exfiltration monitoring.",
     "preventive", ["train", "deploy"],
     dict(ml=["ML05"], atlas=["AML.M0005", "AML.M0012"], aix=["RUNTIME MODEL CONFIDENTIALITY", "CONF COMPUTE", "MODEL OBFUSCATION"], rmf=["MEASURE 2.7"], g600=["SEC", "CBRN"], eu=["Art. 55"])),
    ("ACC-03", "Hidden context hygiene",
     "Keep secrets, credentials and access decisions out of system prompts and model context, and enforce them outside the model.",
     "preventive", ["design"],
     dict(llm=["LLM08", "LLM02"], aix=["MODEL INPUT CONFIDENTIALITY"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("ACC-04", "Structured release and access",
     "Release capable models through staged, structured access instead of open weights when misuse risk is high, and limit published technical detail.",
     "preventive", ["deploy"],
     dict(atlas=["AML.M0000", "AML.M0001", "AML.M0017"], aix=["DISCRETE"], rmf=["MANAGE 1.3"], g600=["CBRN", "SEC"], eu=["Art. 55"])),
    ("ACC-05", "User verification for high-risk capabilities",
     "Verify identity and purpose before granting access to high-risk capabilities such as biology tools or bulk generation.",
     "preventive", ["deploy"],
     dict(atlas=["AML.M0019"], rmf=["MANAGE 1.3"], g600=["CBRN", "INFO"])),
    ("ACC-06", "Exposed AI service discovery",
     "Continuously scan owned address space, cloud accounts and repositories for model servers, vector stores, notebooks and agent endpoints reachable without authentication, and close them.",
     "detective", ["operate"],
     dict(rmf=["MEASURE 2.7"], g600=["SEC"])),
    # ---------------- Runtime
    ("RUN-01", "Resource quotas and DoS protection",
     "Enforce per-user token, cost and concurrency quotas and validate input size to prevent denial of service and runaway spend.",
     "preventive", ["operate"],
     dict(llm=["LLM06"], atlas=["AML.M0004", "AML.M0036"], aix=["LIMIT RESOURCES", "DOS INPUT VALIDATION", "RATE LIMIT"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("RUN-02", "Kill switch and rollback",
     "Be able to disable, roll back or degrade a model or agent to a safe fallback within a defined time.",
     "corrective", ["operate"],
     dict(asi=["ASI08", "ASI10"], rmf=["MANAGE 2.4", "MEASURE 2.6"], iso=["A.6.2.6"], eu=["Art. 14"])),
    ("RUN-03", "Runtime integrity protection",
     "Detect tampering with deployed models, prompts, configuration and I/O pipelines at runtime.",
     "detective", ["operate"],
     dict(ml=["ML09", "ML10"], atlas=["AML.M0014"], aix=["RUNTIME MODEL INTEGRITY", "RUNTIME MODEL IO INTEGRITY"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    ("RUN-04", "Retrieval store access control",
     "Enforce per-user permissions and tenant isolation in vector stores and RAG indexes, and validate ingested documents.",
     "preventive", ["operate"],
     dict(llm=["LLM09", "LLM02"], aix=["AUGMENTATION DATA CONFIDENTIALITY", "AUGMENTATION DATA INTEGRITY"], atlas=["AML.M0005"], rmf=["MEASURE 2.7"], g600=["PRIV", "SEC"])),
    ("RUN-05", "AI stack vulnerability management",
     "Scan and patch model servers, frameworks, agents and dependencies, and include AI components in penetration tests.",
     "preventive", ["operate"],
     dict(llm=["LLM04"], asi=["ASI04"], ml=["ML06"], atlas=["AML.M0016"], aix=["SECDEV PROGRAM", "DEV SECURITY"], rmf=["MEASURE 2.7"], g600=["SEC"], eu=["Art. 15"])),
    ("RUN-06", "Accelerator isolation and hardware integrity",
     "Run sensitive models on single-tenant or confidential-computing accelerators, clear device memory between workloads, and verify hardware and firmware supply.",
     "preventive", ["deploy", "operate"],
     dict(aix=["CONF COMPUTE"], rmf=["MEASURE 2.7"], g600=["SEC"], eu=["Art. 15"])),
    # ---------------- Monitoring
    ("MON-01", "AI telemetry logging",
     "Log prompts, outputs, tool calls and decisions with tamper-evident, access-controlled retention.",
     "detective", ["operate"],
     dict(asi=["ASI08", "ASI10"], atlas=["AML.M0024"], aix=["MONITOR USE"], rmf=["MEASURE 2.4", "MANAGE 4.1"], iso=["A.6.2.8"], eu=["Art. 12", "Art. 26"])),
    ("MON-02", "Abuse and misuse monitoring",
     "Detect coordinated misuse, influence operations and policy violations across accounts and act on them.",
     "detective", ["operate"],
     dict(atlas=["AML.M0024"], aix=["MONITOR USE"], rmf=["MEASURE 3.1", "MANAGE 4.1"], g600=["INFO", "CBRN"], eu=["Art. 72"])),
    ("MON-03", "Drift and performance monitoring",
     "Monitor accuracy, bias and data drift in production and trigger revalidation when thresholds are crossed.",
     "detective", ["operate"],
     dict(ml=["ML08"], aix=["CONTINUOUS VALIDATION"], rmf=["MEASURE 2.4", "MEASURE 4.3"], g600=["CONF", "BIAS"], iso=["A.6.2.6"], eu=["Art. 72"])),
    ("MON-04", "AI incident response and reporting",
     "Run an AI-specific incident process with triage, containment, root cause and mandatory regulator notification.",
     "corrective", ["operate"],
     dict(rmf=["GOVERN 4.3", "MANAGE 2.3", "MANAGE 4.3"], iso=["A.8.4"], eu=["Art. 55", "Art. 73"])),
    ("MON-05", "User feedback and flagging",
     "Let users and affected people flag harmful or wrong outputs and route reports to owners with response targets.",
     "detective", ["operate"],
     dict(rmf=["GOVERN 5.1", "MEASURE 3.3", "MANAGE 4.1"], g600=["HAIC"], iso=["A.8.3"])),
    ("MON-06", "AI decoys and honeytokens",
     "Deploy decoy AI endpoints, agent tools, credentials and documents that no legitimate user touches, and alert on any interaction.",
     "detective", ["operate"],
     dict(atlas=["AML.M0039"], rmf=["MEASURE 2.7"], g600=["SEC"])),
    # ---------------- Human oversight and transparency
    ("HUM-01", "Meaningful human oversight",
     "Design review and override points where qualified people can understand, question and reverse consequential decisions.",
     "preventive", ["design", "operate"],
     dict(asi=["ASI09"], aix=["OVERSIGHT"], rmf=["GOVERN 3.2", "MAP 3.5"], g600=["HAIC"], iso=["A.9.2"], eu=["Art. 14", "Art. 26"])),
    ("HUM-02", "AI interaction disclosure",
     "Tell people when they are interacting with AI or seeing AI-generated content.",
     "preventive", ["operate"],
     dict(aix=["AI TRANSPARENCY"], rmf=["MEASURE 2.8"], g600=["HAIC", "INFO"], iso=["A.8.2"], eu=["Art. 50"])),
    ("HUM-03", "Model and system documentation",
     "Publish model and system cards covering intended use, limitations, evaluations and known risks.",
     "preventive", ["deploy"],
     dict(aix=["AI TRANSPARENCY"], rmf=["GOVERN 4.2", "MAP 2.2", "MEASURE 2.8"], iso=["A.6.2.7", "A.8.2", "A.8.5"], eu=["Art. 11", "Art. 13", "Art. 53"])),
    ("HUM-04", "Anti-manipulation design",
     "Prevent sycophancy, dark patterns, exploitative persuasion and engineered emotional dependence in system behaviour and UX.",
     "preventive", ["design", "train"],
     dict(asi=["ASI09"], rmf=["MAP 5.1", "MEASURE 2.6"], g600=["HAIC"], eu=["Art. 5"])),
    ("HUM-05", "Overreliance mitigation",
     "Add verification prompts, friction and skill-preserving workflows so users do not defer blindly to the system.",
     "preventive", ["design", "operate"],
     dict(llm=["LLM07"], asi=["ASI09"], rmf=["MAP 3.4"], g600=["HAIC", "CONF"], eu=["Art. 14"])),
    ("HUM-06", "Contestability and recourse",
     "Give affected people an explanation of decisions and a route to appeal to a human.",
     "corrective", ["operate"],
     dict(rmf=["MANAGE 4.1"], g600=["BIAS"], iso=["A.8.3"], eu=["Art. 86"])),
    ("HUM-07", "Faithful action display",
     "Show the exact tool call, target and parameters wherever a user approves or reviews an agent action, never a model-written summary, and keep chat history tamper-evident.",
     "preventive", ["design", "operate"],
     dict(asi=["ASI09"], aix=["OVERSIGHT"], g600=["HAIC"], eu=["Art. 14"])),
    # ---------------- Societal and environmental
    ("SOC-01", "Energy and emissions accounting",
     "Measure and report energy, water and carbon for training and inference and set reduction targets.",
     "detective", ["train", "operate"],
     dict(rmf=["MEASURE 2.12"], g600=["ENV"], iso=["A.4.5", "A.5.5"], eu=["Art. 53"])),
    ("SOC-02", "Labour impact assessment",
     "Assess effects on jobs, skills and working conditions and plan consultation, retraining and transition support.",
     "preventive", ["design"],
     dict(rmf=["MAP 3.2", "MAP 5.1"], iso=["A.5.5"])),
    ("SOC-03", "Compute and training-run reporting",
     "Track and report large training runs and compute use to oversight bodies when regulatory thresholds are reached.",
     "detective", ["train"],
     dict(rmf=["GOVERN 1.6"], g600=["CBRN"], eu=["Art. 52", "Art. 55"])),
    ("SOC-04", "Cross-industry safety information sharing",
     "Share incidents, vulnerabilities and dangerous-capability findings with peers, CERTs and authorities through coordinated disclosure.",
     "detective", ["operate"],
     dict(atlas=["AML.M0042"], rmf=["GOVERN 4.3"], iso=["A.8.5"], eu=["Art. 73"])),
]

# ATLAS links a technique to a control only through its mitigations, and lists none for about 40 techniques.
# These are this catalog's own links for those; the site shows them apart from ATLAS's.
TECHNIQUES = {
    "GOV-02": ["AML.T0048", "AML.T0048.002", "AML.T0048.003"],
    "GOV-06": ["AML.T0011.003"],
    "MON-02": ["AML.T0065"],
    "MON-04": ["AML.T0048", "AML.T0048.000", "AML.T0048.001", "AML.T0048.002", "AML.T0048.003"],
    "SUP-03": ["AML.T0076", "AML.T0123"],
    "SUP-04": ["AML.T0111"],
    "SUP-05": ["AML.T0110", "AML.T0110.001", "AML.T0011.002"],
    "SUP-06": ["AML.T0060"],
    "MOD-02": ["AML.T0065"],
    "INP-01": ["AML.T0065"],
    "INP-02": ["AML.T0134", "AML.T0067.003"],
    "INP-06": ["AML.T0131"],
    "OUT-03": ["AML.T0067.001"],
    "AGT-01": ["AML.T0036", "AML.T0037", "AML.T0075", "AML.T0089"],
    "AGT-02": ["AML.T0048.000"],
    "AGT-03": ["AML.T0105", "AML.T0112"],
    "AGT-08": ["AML.T0097"],
    "AGT-10": ["AML.T0055", "AML.T0083", "AML.T0113", "AML.T0002.002"],
    "ACC-01": ["AML.T0091.001"],
    "ACC-03": ["AML.T0084.000", "AML.T0002.002"],
    "ACC-04": ["AML.T0000.000", "AML.T0000.001", "AML.T0000.002"],
    "ACC-06": ["AML.T0132", "AML.T0006.002", "AML.T0000.003", "AML.T0002.002"],
    "RUN-03": ["AML.T0149"],
    "RUN-06": ["AML.T0150", "AML.T0151", "AML.T0152", "AML.T0153"],
    "HUM-05": ["AML.T0067.003"],
    "HUM-07": ["AML.T0067.002", "AML.T0092"],
}

# Techniques carried out on the attacker's own systems before any contact: nothing in a defender's environment applies.
OUTSIDE = [
    "AML.T0008.000", "AML.T0008.001", "AML.T0008.002", "AML.T0008.003", "AML.T0008.004", "AML.T0008.005",
    "AML.T0016.000", "AML.T0016.001", "AML.T0016.003", "AML.T0016.004",
    "AML.T0017", "AML.T0017.000", "AML.T0017.002", "AML.T0017.004",
    "AML.T0066", "AML.T0087", "AML.T0146",
]

KEYMAP = {
    "llm": "owasp_llm_2026", "asi": "owasp_agentic_2026", "ml": "owasp_ml_2023", "aix": "owasp_aix",
    "atlas": "mitre_atlas", "rmf": "nist_ai_rmf", "g600": "nist_ai_600_1", "iso": "iso_42001", "eu": "eu_ai_act",
}


def slug(s):
    return "-".join("".join(ch if ch.isalnum() else " " for ch in s.lower()).split())


def item_link(fw, iid, name):
    """The page or section a framework item lives on; None falls back to the framework url."""
    n = iid[-7:-5] if ":" in iid else iid[-2:]
    if fw == "owasp_llm_2026":
        return f"https://genai.owasp.org/llm2026/llm{n}2026-{slug(name)}/"
    if fw == "owasp_llm_2025":
        return f"https://genai.owasp.org/llmrisk/llm{n}{'' if n == '01' else '2025'}-{slug(name)}/"
    if fw == "owasp_agentic_2026":
        return f"https://genai.owasp.org/agentic-applications-2026/asi{n}-{slug(name)}/"
    if fw == "owasp_ml_2023":
        return f"https://mltop10.info/{iid.replace(':', '_')}-{name.replace(' ', '_')}.html"
    if fw == "owasp_aix":
        return f"https://owaspai.org/goto/{''.join(ch for ch in iid.lower() if ch.isalnum())}/"
    if fw == "mitre_atlas":
        return f"https://atlas.mitre.org/mitigations/{iid}"
    if fw == "nist_ai_rmf":
        return f"https://airc.nist.gov/airmf-resources/playbook/{iid.split()[0].lower()}/"
    if fw == "eu_ai_act":
        return f"https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-{iid.split()[-1]}"
    return None


def build():
    controls = []
    seen = set()
    for cid, name, objective, ctype, lifecycle, refs in C:
        assert cid not in seen, cid
        seen.add(cid)
        out = {}
        for k, vals in refs.items():
            fw = KEYMAP[k]
            if k == "llm":
                out["owasp_llm_2026"] = [f"{v}:2026" for v in vals]
                out["owasp_llm_2025"] = sorted({f"{LLM_2026_TO_2025[v]}:2025" for v in vals})
                continue
            vals = [f"{v}:2023" if k == "ml" else v for v in vals]
            items = FRAMEWORKS[fw]["items"]
            for v in vals:
                assert not items or v in items, (cid, fw, v)
            out[fw] = vals
        controls.append({
            "id": cid, "family": cid.split("-")[0], "name": name, "objective": objective,
            "type": ctype, "lifecycle": lifecycle, "refs": out,
            **({"techniques": TECHNIQUES[cid]} if cid in TECHNIQUES else {}),
        })
    # every technique is either reached by a control or listed as outside, never both
    known = {t["id"] for t in ATLAS["techniques"]}
    reached = {t for c in controls for t in c.get("techniques", [])}
    reached |= {t for c in controls for m in c["refs"].get("mitre_atlas", []) for t in ATLAS["mitigations"][m]["techniques"]}
    assert TECHNIQUES.keys() <= seen and reached <= known, reached - known
    assert set(OUTSIDE) == known - reached, (sorted(set(OUTSIDE) & reached), sorted(known - reached - set(OUTSIDE)))
    frameworks = {}
    for fw, f in FRAMEWORKS.items():
        # NIST AI RMF lists no items; its subcategories come from the controls' refs
        ids = f["items"] or {v: v for c in controls for v in c["refs"].get(fw, [])}
        links = {iid: u for iid, name in ids.items() if (u := item_link(fw, iid, name))}
        frameworks[fw] = {**f, "links": dict(sorted(links.items()))} if links else f
    return {"version": "2026-12-14", "families": FAMILIES, "frameworks": frameworks, "controls": controls, "outside": OUTSIDE}


if __name__ == "__main__":
    data = build()
    with open("data/controls.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    print(f"wrote {len(data['controls'])} controls")
