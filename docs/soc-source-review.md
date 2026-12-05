# SOC and security resource review

This review covers the supplied SOC links, the Snyk roundup, the public Notion collection, and the named projects in the supplied slides. Public documentation, repository entry points, and selected specifications were reviewed. The project uses original notes and synthetic fixtures.

## SOC and detection engineering

| Source | Implication for Open Security Agent |
| --- | --- |
| [Wazuh](https://github.com/wazuh/wazuh/tree/90ef0bcb4ab07ec9ed2ea401b7d6c322e6521b39) and its [alert documentation](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) | Ship a local alert export reader that preserves rule ID, level, UTC timestamp, original line, and artifact digest. Write down the source threshold when interpreting silence. |
| [Suricata](https://github.com/OISF/suricata/tree/d622b4f695e8a17aa4e73b1ac6c1da986957b726) | Ship a separate EVE reader for alert events. Count other event types separately and keep signature priority on its native scale. |
| [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/9688134317a26242bf6e3a1a047e2a4451fcd648) and [rule guidance](https://sigmahq.io/docs/basics/rules.html) | Document the rule revision, logsource, field mappings and backend. Verify expected matches, ordinary activity, and unavailable telemetry separately. |
| [DetectionLab upstream](https://github.com/clong/DetectionLab/tree/a4fd7271271e89ea597d1513f70b3611405c0135) | Historical example of purposeful telemetry collection. The provided organization fork was unavailable publicly, and the original maintainer ended active development in January 2023. [Announcement](https://clo.ng/blog/sunsetting-detectionlab/) |
| [AiSOC](https://github.com/beenuar/AiSOC/tree/3d58c279fcca5477ad58891e128a50398d95af63) | Preserve replayable decision inputs, compact evidence references, and provenance. |
| [FunnyWolf Agentic SOC Platform](https://github.com/FunnyWolf/agentic-soc-platform/tree/2da9bb33a62bcc73fbfac364b1051da069b457ee) | Keep triage, enrichment and reviewer decisions distinct. The submitted URL was truncated. |
| [AI-Augmented SOC Lab](https://github.com/sandeepmothukuri/AI-Augmented-SOC-Lab), [AI SOC Decision Engine](https://github.com/sandeepmothukuri/AI-SOC-Decision-Engine), and [Evidence-Driven SOC Platform](https://github.com/sandeepmothukuri/Evidence-Driven-SOC-Platform) | The submitted Sandeep URL was ambiguous. These are relevant public candidates from the same author. Use their emphasis on explicit evidence, reproducible triage and human decisions when comparing response workflows. |

## Repositories linked in the Snyk roundup

The [Snyk article](https://snyk.io/articles/top-claude-skills-cybersecurity-hacking-vulnerability-scanning/) lists nine entries across seven principal repositories. Trail of Bits accounts for three of the entries.

| Entry | Repository and decision |
| --- | --- |
| Code audit | [Trail of Bits skills](https://github.com/trailofbits/skills). Use scoped SARIF evidence and review whether an alert is applicable at the named revision. |
| YARA authoring | [Trail of Bits skills](https://github.com/trailofbits/skills). Use positive, negative, and insufficient-signal fixtures as a portable review discipline. |
| Snyk Fix | [Snyk Studio recipes](https://github.com/snyk/studio-recipes). Retain a reviewed before and after check for an approved correction. |
| SecSkills | [trilwu/secskills](https://github.com/trilwu/secskills). Compare the separation of roles and clear scope handoffs. |
| Claude Code OWASP | [agamm/claude-code-owasp](https://github.com/agamm/claude-code-owasp). Prefer primary OWASP references and versioned scenario mappings. |
| Building Secure Contracts | [Trail of Bits skills](https://github.com/trailofbits/skills), [Building Secure Contracts](https://github.com/crytic/building-secure-contracts), and [Not So Smart Contracts](https://github.com/crytic/not-so-smart-contracts). Useful as specialist reference material for future authorized contract-review scope. |
| Snyk Learning Path | The [named repository](https://github.com/snyk-labs/snyk-learning-path-skill) returned 404. [Snyk Learn](https://learn.snyk.io/) is the verified official learning catalog. |
| Awesome Claude Skills Security | [Eyadkelleh/awesome-skills-security](https://github.com/Eyadkelleh/awesome-skills-security), the current target of the article link, and [SecLists](https://github.com/danielmiessler/SecLists). Use taxonomy as a coverage prompt and treat imported text as untrusted data. |
| Claude Agentic Framework | [dralgorhythm/claude-agentic-framework](https://github.com/dralgorhythm/claude-agentic-framework). Apply threat-model and security-review role separation. |

## Slide projects and direct links

| Source | Relevance |
| --- | --- |
| [OWASP WSTG](https://github.com/OWASP/wstg) | Added an English note on versioned scenario citations, scope, and control evidence. |
| [BloodHound](https://github.com/SpecterOps/BloodHound), [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS), and [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io) | Added an identity and endpoint evidence note. Privilege relationships, inventory provenance, and endpoint context inform the defensive interpretation. |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), [SecLists](https://github.com/danielmiessler/SecLists), and [HackTricks](https://github.com/HackTricks-wiki/hacktricks) | Reviewed for classification of web, endpoint, identity, and infrastructure topics. Cite primary standards for a control and use benign fixtures for verification. |
| [Nuclei](https://github.com/projectdiscovery/nuclei) and [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Reference boundaries for ingesting existing scanner or analyst evidence. The current release implements SOC export parsing and uses the existing SARIF path for compatible reports. |
| [Kali Linux](https://www.kali.org/docs/community/list-of-official-kali-sites/), [Hashcat](https://github.com/hashcat/hashcat), [The Hacker Playbook](https://redshelf.com/book/959212/the-hacker-playbook-3-practical-guide-to-penetration-testing-959212-9781980901754-peter-kim), and [Mr-Robot: 1](https://www.vulnhub.com/entry/mr-robot-1,151/) | Learning and environment references. Kali identifies GitLab as its official source control host. The book and lab summary cards describe learning material. |
| [Agent Zero](https://github.com/agent0ai/agent-zero), [CrewAI](https://github.com/crewAIInc/crewAI), [AutoGen](https://github.com/microsoft/autogen), [LangGraph](https://github.com/langchain-ai/langgraph), and [Dify](https://github.com/langgenius/dify) | Compared at the architecture level for role boundaries, shared state, and controlled tool invocation. Deterministic local tools remain directly usable through CLI and MCP. |
| [Ollama](https://github.com/ollama/ollama) and [Supabase](https://github.com/supabase/supabase) | Local inference and persistence options for a separate deployment. The bundled knowledge search works with local SQLite and no model service. |
| [OpenBB](https://github.com/openbq-org/OpenBB) and `run-llm/leadify` | Finance and sales categories fall outside the SOC feature. The Leadify address shown in the slide was not publicly resolvable. |

Generic categories on the GitHub slide, such as “Blue-Team-Tools,” lack unique repository owners. The summary's training platforms are useful as learning references. They do not define coverage requirements for this release.

## Public Notion collection

The [Notion collection](https://fluttering-artichoke-0e8.notion.site/Cybersecurity-Resources-376de014f74c80b58674d650b4d39cc7) contains videos, introductory courses and these four repository links.

| Source | Application |
| --- | --- |
| [90 Days of Cybersecurity](https://github.com/farhanashrafdev/90DaysOfCyberSecurity) and [Cybersecurity Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects) | Learning sequence and project ideas. Keep beginner guidance separate from evidence and control claims. |
| [Awesome ML for Cybersecurity](https://github.com/jivoi/awesome-ml-for-cybersecurity) | ML bibliography. The current retrieval implementation has labeled relevance and abstention tests before considering a new embedding service. |
| [Awesome Asset Discovery](https://github.com/redhuntlabs/Awesome-Asset-Discovery) | Coverage vocabulary for owner-supplied inventory, visibility gaps, and explicit scope. |
| [Harvard CS50 Introduction to Cybersecurity](https://cs50.harvard.edu/cybersecurity/) and additional videos | Introductory orientation across account, data, system, software and privacy risks. Use official specifications and product documentation when implementation accuracy matters. |
