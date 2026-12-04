Product direction: more than a Dependabot replacement
I would position this as a self-hosted dependency intelligence and supply-chain security platform.

The difference matters. Dependabot and Renovate primarily automate dependency updates. Security scanners find known vulnerabilities. Tools such as Socket go further by looking for suspicious package behaviour and supply-chain risks. OWASP Dependency-Track provides another important reference: maintaining a component inventory and continuously matching it against vulnerability information. GitHub Docs+3


The opportunity is to bring these capabilities together into one coherent product:
The platform
Dependency management

Discover, inventory, update and group dependencies.
Security scanning

CVEs, vulnerable versions, malware and package risks.
Threat intelligence

Advisories, exploit reports, research, community signals and X.
Agentic remediation

Investigate, explain, patch, test and open pull requests.
Self-hosted control plane
Git providers, execution workers, database, vulnerability intelligence cache, policies, APIs, CLI and MCP.
What the competition tells us
There is no reason to recreate mature scanning and update engines.
Project	What to learn from it
Renovate	The strongest starting point for configurable, multi-platform dependency updates. Its self-hosted CLI supports GitHub, GitLab, Gitea, Forgejo, Bitbucket and other platforms. 
GitHub+1
Dependabot Core	Language-specific update logic and package-manager adapters. It is a collection of Ruby packages, not the whole GitHub-hosted Dependabot service. 
GitHub+1
OSV-Scanner	Lockfile and SBOM vulnerability matching, broad ecosystem coverage and call analysis to help reduce false positives. 
GitHub+1
Syft + Grype	SBOM generation and vulnerability scanning across source, filesystems, containers and SBOMs. Grype also supports EPSS, KEV and VEX-related workflows. 
GitHub+1
Trivy	Broad scanning across repositories, images, filesystems and infrastructure.
OWASP Dependency-Track	Persistent component inventory, continuous vulnerability monitoring and policy governance. 
OWASP Foundation
Socket	Supply-chain risks beyond CVEs: malware, typosquatting, suspicious install scripts, obfuscation, risky APIs and package behaviour. 
Socket+1
Snyk / Mend / Endor Labs	Developer experience, risk prioritisation, commercial SCA features and enterprise workflows.
The price opportunity is real, but the competitors already have substantial free offerings. Renovate OSS is free to self-host; Mend also offers free community hosting. Socket currently advertises a $0 tier with usage limits and paid plans, while Snyk has a free plan and a paid Team offering. mend.io+3


So the product cannot win merely by being free. It needs to win by being fully self-hostable, configurable, provider-independent, comprehensive, agent-friendly, transparent and inexpensive to operate.
The most important architectural decision
Build the product as an intelligent control plane around existing engines:
- Renovate: dependency update discovery, version resolution, lockfile changes and update PRs.
- OSV-Scanner: source and SBOM vulnerability scanning.
- Syft: SBOM generation.
- Grype and Trivy: additional scanning coverage.
- OpenSSF and package metadata: repository and package health signals.
- Custom platform layer: normalized inventory, advisory correlation, prioritisation, dashboard, policies, agents and orchestration.
This avoids spending years rebuilding functionality other projects already provide.

The intelligence layer should distinguish four things that are often confused: technical severity, likelihood of exploitation, relevance to your actual projects, and confidence in the evidence. EPSS, for example, estimates the probability of exploitation activity in the next 30 days; it is not itself a complete assessment of risk to a specific application. first.org+1


One more important point: X should be an optional intelligence provider, not a dependency of the platform. Its current developer API uses consumption-based billing, including a published charge for reading posts. This has direct implications for operating costs and should be budgeted and configurable per instance. developer.x.com

Okay, let's first think of the name and then build the handoff prompt with the name already in it. I like something like Kern, Dependabot and Renovate also Trivy and Socket. I like these. So let's think of a direction that we could use. After we agree on the name, we can give and write the full handoff - also the context window is limited, i chose the name TORQ can we build the handoff with that name
Worked for 12s
Creating TORQ handoff
TORQ is a strong choice. I'd keep it exactly as written: short, memorable, technical, and consistent with the naming style of KERN, Trivy, Renovate and Socket.

I'd position TORQ as a sibling product to KERN:
- KERN \u2014 CI/CD orchestration and execution.
- TORQ \u2014 Dependency intelligence, vulnerability monitoring and automated remediation.
They should share engineering standards and infrastructure patterns where sensible, but remain independently installable products.

My preferred tagline:

TORQ \u2014 Know what you depend on. Fix what matters.

Below is the full handoff prompt. I've deliberately included context-window management: the agent must establish durable project documentation, work in phases, and leave enough information for another agent to continue without needing the entire conversation.
TORQ \u2014 Master Product, Architecture & Engineering Handoff
0. Mission
You are the founding engineering team responsible for building TORQ.

Your responsibility is to research, architect, implement, test and deliver a production-quality, open-source, self-hosted dependency intelligence and software supply-chain security platform.

This is not a request to create a basic Dependabot clone, a dashboard around Renovate, or another vulnerability scanner.

The objective is to build a complete alternative to the existing commercial and open-source ecosystem.

TORQ should combine:
- Dependency discovery and inventory.
- Automated dependency updates.
- Vulnerability scanning.
- Software supply-chain security.
- Package and repository risk analysis.
- Security intelligence aggregation.
- Continuous vulnerability monitoring.
- Prioritization and remediation.
- Autonomous AI agent workflows.
- A comprehensive visual dashboard.
- Multi-platform Git provider integrations.
- Self-hosted execution and infrastructure.
- Extensible scanners, data sources and integrations.
It should be genuinely useful for developers and organizations that want to understand what their software depends on, identify what is dangerous, understand why it matters, and fix problems efficiently.

Product: TORQ
Tagline: Know what you depend on. Fix what matters.
Category: Open-source, self-hosted dependency intelligence and supply-chain security platform.

The product must be:
- Open source.
- Self-hostable.
- Configurable.
- Multi-platform.
- Agent-native.
- API-first.
- CLI-friendly.
- MCP-compatible.
- Fast and resource-efficient.
- Secure by default.
- Enterprise-capable.
- Useful without paid external services.
The default experience should be fully functional without requiring a subscription, hosted cloud service, commercial vulnerability database or proprietary AI provider.
1. Product Philosophy
TORQ follows the same philosophy behind KERN.

KERN was created because existing CI/CD solutions did not provide the desired combination of openness, self-hosting, configurability, efficiency and control.

TORQ should follow that same philosophy.

The goal is to create an open-source product that can be used every day, including by its own maintainers, and that can compete with established commercial alternatives.
Core principles
1. Open source without artificial feature restrictions.
2. Self-hosting as a first-class deployment model.
3. No mandatory external cloud.
4. No mandatory AI provider.
5. No vendor lock-in.
6. Multiple independent scanning engines.
7. Multiple intelligence sources.
8. Transparent vulnerability prioritization.
9. Automated remediation with human control.
10. First-class support for autonomous agents.
11. Comprehensive and useful dashboards.
12. Extensible architecture.
13. Efficient resource utilization.
14. Strong security and reliability.
15. Community-driven development.
Do not build an artificial SaaS architecture that makes self-hosting unnecessarily difficult.

Do not make basic security functionality dependent on a paid tier.

Do not hide important functionality behind arbitrary limits.

If an external provider charges for its API, make that integration optional and explain the cost.
2. Existing Projects and Research
Do not start from scratch where mature software already exists.

You must research existing open-source and commercial solutions before committing to major architectural decisions.

The following projects are mandatory research references.
Primary references
Renovate
https://github.com/renovatebot/renovate

Our primary reference for dependency automation.

Investigate:
- Dependency discovery.
- Package manager support.
- Version resolution.
- Update strategies.
- Lockfile updates.
- Grouped updates.
- Scheduling.
- Automerge policies.
- Configuration.
- Git provider integrations.
- Pull request generation.
- Self-hosted operation.
- Extensibility.
Renovate should be evaluated as a potential reusable update engine, not automatically replaced.
Dependabot
https://github.com/dependabot
https://github.com/dependabot/dependabot-core

Investigate:
- Package ecosystem coverage.
- Update strategies.
- Security update workflows.
- Dependency file handling.
- Language-specific update implementations.
- GitHub integration.
Understand the difference between Dependabot Core and the complete GitHub-hosted Dependabot product.
Grype
https://github.com/anchore/grype

Investigate:
- Vulnerability matching.
- SBOM scanning.
- Database updates.
- Severity classification.
- Image and filesystem scanning.
- Ignore rules.
- VEX support.
- EPSS and KEV integration.
Syft
https://github.com/anchore/syft

Investigate:
- SBOM generation.
- Package discovery.
- Container analysis.
- Source filesystem analysis.
- Package metadata.
- Supported ecosystems.
- CycloneDX and SPDX output.
Trivy
https://github.com/aquasecurity/trivy

Investigate:
- Vulnerability scanning.
- Misconfiguration scanning.
- Secret scanning.
- Container image scanning.
- Filesystem scanning.
- Repository scanning.
- SBOM support.
- Plugin architecture.
- Database update mechanisms.
Socket
https://github.com/SocketDev

Investigate its approach to:
- Package risk.
- Malware detection.
- Suspicious installation scripts.
- Typosquatting.
- Dependency confusion.
- Obfuscated packages.
- Supply-chain attacks.
- Package behaviour analysis.
- Developer-facing security information.
Do not limit security analysis to known CVEs.
Snyk
https://github.com/snyk/
https://snyk.io/

Research its commercial product capabilities:
- Software composition analysis.
- Developer workflows.
- Prioritization.
- Fix suggestions.
- Security reporting.
- Enterprise controls.
- Integration ecosystem.
Additional mandatory research
Investigate:
- OWASP Dependency-Track.
- OWASP Dependency-Check.
- OSV-Scanner.
- OpenSSF Scorecard.
- GitHub Advisory Database.
- OSV.dev.
- NVD.
- CISA Known Exploited Vulnerabilities.
- EPSS.
- CycloneDX.
- SPDX.
- VEX.
- Mend.
- Endor Labs.
- JFrog Xray.
- GitLab Dependency Scanning.
- GitHub Advanced Security.
- Chainguard.
- FOSSA.
- Semgrep.
Find other relevant projects rather than limiting research to this list.
Research requirements
For every relevant competitor, document:
- Main purpose.
- Supported ecosystems.
- Supported Git providers.
- Deployment model.
- Open-source status.
- License.
- Free functionality.
- Paid functionality.
- Major limitations.
- Technical architecture.
- Available APIs.
- CLI support.
- MCP or agent support.
- Extensibility.
- Performance considerations.
Do not confuse popularity with technical superiority.

Use actual source repositories, documentation, release notes and product pricing pages.

Record research sources and access dates.

Create:

docs/research/competitive-analysis.md

docs/research/technology-landscape.md

docs/research/licensing.md

docs/research/product-opportunities.md

The research must lead to concrete architecture decisions.
3. Mandatory Existing Project Reuse \u2014 KERN
KERN is an existing project owned by the same developer.

Repository:
https://github.com/Dvorinka/kern

The local KERN codebase is a mandatory source of architectural and implementation reuse.

It is available in the developer's local environment.

Do not rely only on its public README.

You must locate the actual local repository and inspect its source code.

Do not assume its filesystem path.

Search available workspace directories and inspect the project structure.
Mandatory skill
Before implementing anything, locate and read the installed skill:

tdvorak-fullstack

This skill defines the developer's full-stack engineering standards and must be treated as a mandatory project requirement.

Find its actual installed location using the available skill discovery mechanism.

Read the complete skill instructions and any relevant supporting files.

Apply its standards throughout the project.

If the skill is unavailable, document that explicitly and inspect the existing KERN project for its established engineering conventions. Do not silently pretend the skill was used.
KERN investigation
Inspect:
- Backend architecture.
- Frontend architecture.
- Component system.
- Styling conventions.
- Design tokens.
- Dashboard layouts.
- Navigation.
- Authentication.
- Database structure.
- API design.
- GitHub App integration.
- OAuth and installation flows.
- Webhooks.
- Project connections.
- Connection state.
- Background workers.
- Job execution.
- Logging.
- Audit trails.
- Secrets management.
- Encryption.
- CLI.
- Configuration.
- Docker deployment.
- Testing.
- Documentation.
- Error handling.
Identify which modules can be reused directly and which should be independently implemented.
Reuse strategy
Prioritize reuse of:
- GitHub App connection flow.
- GitHub installation management.
- Repository connection model.
- Webhook processing patterns.
- Project connection interface.
- Dashboard design patterns.
- Navigation and layout components.
- Shared design tokens.
- Authentication patterns.
- API conventions.
- Background task orchestration.
- Audit log patterns.
- Secret encryption and storage.
- Worker registration and execution patterns.
- Health checks.
- Logging.
- Deployment infrastructure.
- CLI conventions.
- Existing integrations.
Where possible, extract reusable functionality into well-defined packages.

Do not duplicate the same functionality in different forms.

However, do not introduce tight runtime coupling between TORQ and KERN.

TORQ must remain independently installable and operable.

KERN may optionally be used for execution orchestration in a future integration.
Reuse report
Create:

docs/architecture/kern-reuse-analysis.md

For every candidate module, document:
Component	Existing implementation	Reuse decision	Required changes
GitHub App	Inspected source	Reuse/adapt/rebuild	Explanation
Webhooks	Inspected source	Reuse/adapt/rebuild	Explanation
Dashboard	Inspected source	Reuse/adapt/rebuild	Explanation
Workers	Inspected source	Reuse/adapt/rebuild	Explanation
Secrets	Inspected source	Reuse/adapt/rebuild	ExplanationDo not copy entire directories without understanding their dependencies.

Reuse logic and architecture, not just appearance.
4. Product Architecture
TORQ should consist of several clearly separated functional layers.
Layer A \u2014 Connections
Connect repositories and organizations from external Git providers.

Initial priority:
1. GitHub App.
2. GitHub.com.
3. GitHub Enterprise Server.
4. GitLab.com.
5. Self-managed GitLab.
6. Gitea.
7. Forgejo.
8. Bitbucket.
9. Generic Git repository integrations.
Use a provider abstraction.

Do not make GitHub-specific assumptions throughout the application.

A provider should implement a common interface for:
- Authentication.
- Installation management.
- Repository discovery.
- Repository metadata.
- Branch information.
- File access.
- Pull request creation.
- Pull request updates.
- Commit status.
- Webhook verification.
- Webhook processing.
- Comments.
- Labels.
- Repository permissions.
Not all providers will support every operation.

Represent capabilities explicitly.
GitHub App
Implement a polished GitHub App integration based on the KERN implementation.

The setup process should include:
1. Create a GitHub App or use an existing application.
2. Configure credentials.
3. Install the application into an organization or personal account.
4. Select repositories.
5. Receive installation events.
6. Verify webhooks.
7. Import repository metadata.
8. Discover dependencies.
9. Start initial scanning.
10. Display connected projects.
Support multiple installations and multiple organizations.

Allow administrators to connect more than one GitHub account or organization.

Use minimal permissions.

Avoid requesting write access when read access is sufficient.

Request pull request write permissions only when automated remediation is enabled.

Provide clear installation instructions and permission explanations.
Connection management
Create a dedicated connections interface.

Display:
- Provider.
- Organization.
- Installation.
- Connected repositories.
- Connection status.
- Last synchronization.
- Webhook health.
- Permissions.
- Error state.
- Last successful scan.
Support:
- Reconnect.
- Disconnect.
- Repository selection.
- Organization selection.
- Permission updates.
- Connection diagnostics.
- Synchronization retry.
5. Dependency Intelligence Engine
This is the foundation of TORQ.

The platform must know what each connected repository depends on.
Dependency discovery
Discover dependencies from:
- package.json.
- package-lock.json.
- npm and pnpm lockfiles.
- yarn.lock.
- bun.lock and bun.lockb where supported.
- requirements.txt.
- pyproject.toml.
- poetry.lock.
- Pipfile and Pipfile.lock.
- Cargo.toml.
- Cargo.lock.
- go.mod.
- go.sum.
- pom.xml.
- Gradle files and lockfiles.
- Gemfile.
- Gemfile.lock.
- composer.json.
- composer.lock.
- .csproj.
- packages.lock.json.
- Directory.Packages.props.
- pubspec.yaml.
- pubspec.lock.
- Dockerfiles.
- Container images.
- Terraform modules.
- Git submodules.
- GitHub Actions dependencies.
- Other relevant manifest formats.
Research ecosystem coverage and prioritize by real-world usage.

Do not invent support for ecosystems without an actual working parser or scanner.
Dependency inventory
Every repository should have a normalized dependency inventory.

Store:
- Package name.
- Package ecosystem.
- Current version.
- Latest available version.
- Manifest location.
- Lockfile location.
- Direct or transitive dependency.
- Dependency depth.
- Parent dependency.
- Resolved package identifier.
- Registry.
- License.
- Package metadata.
- First detected time.
- Last observed time.
- Update availability.
- Vulnerability status.
- Risk information.
Use Package URLs (PURLs) as a canonical package identification mechanism where possible.

Support dependency graph relationships.
Dependency graph
Build a useful dependency graph showing:
- Direct dependencies.
- Transitive dependencies.
- Dependency chains.
- Shared packages across repositories.
- Vulnerability propagation.
- Upgrade paths.
- Dependency ownership.
The graph should help answer:
- Which repositories use this package?
- Which versions are affected?
- Which direct dependency introduces this vulnerable transitive dependency?
- Which update would remove the risk?
- How many projects are affected?
Do not build an unnecessarily expensive graph visualization for every page.

Provide interactive filtering and focused exploration.
6. Dependency Update Engine
Renovate should be the primary reference and initial update engine.

Investigate whether TORQ should:
- Integrate Renovate as an execution engine.
- Run Renovate in isolated workers.
- Provide its own orchestration around Renovate.
- Extend its configuration.
- Eventually replace specific functionality.
Do not rewrite Renovate's package management logic without a clear technical reason.
Update functionality
Support:
- Version updates.
- Security updates.
- Patch updates.
- Minor updates.
- Major updates.
- Lockfile maintenance.
- Dependency grouping.
- Update scheduling.
- Ignore rules.
- Version constraints.
- Release notes.
- Changelogs.
- Upgrade recommendations.
- Pull request generation.
- Pull request status monitoring.
- Automatic retries.
Update policies
Provide configurable policies at:
- Instance level.
- Organization level.
- Repository level.
- Ecosystem level.
- Individual dependency level.
Examples:
- Automatically merge safe patch updates.
- Require review for major updates.
- Group development dependencies.
- Never automatically update a critical package.
- Update security vulnerabilities immediately.
- Schedule non-security updates weekly.
- Require CI success before merging.
Update interface
Display:
- Available updates.
- Current version.
- Target version.
- Version difference.
- Release date.
- Changelog.
- Security information.
- Compatibility risks.
- Related dependencies.
- Pull request status.
- CI status.
- Recommended action.
Allow users to create updates manually.

Support bulk update operations.

Never automatically merge changes by default.
7. Security and Supply-Chain Scanning
TORQ must not rely on a single vulnerability scanner.

Create a scanner integration architecture.
Initial engines
Evaluate and integrate:
- OSV-Scanner.
- Grype.
- Trivy.
- Syft.
- OpenSSF Scorecard.
- Additional suitable scanners.
Use existing tools instead of rebuilding their scanning logic.

Support independent engine configuration.

Each engine should have:
- Version.
- Configuration.
- Execution status.
- Scan duration.
- Last successful run.
- Database version.
- Error information.
- Supported scan types.
Scan types
Support:
1. Dependency vulnerabilities.
2. Container vulnerabilities.
3. Filesystem vulnerabilities.
4. SBOM analysis.
5. License risks.
6. Secret detection.
7. Misconfiguration detection.
8. Repository security posture.
9. Package supply-chain risks.
10. Malicious package intelligence.
Clearly distinguish supported capabilities from planned ones.
SBOM
Generate and ingest:
- CycloneDX.
- SPDX.
Support:
- Source repository SBOMs.
- Container SBOMs.
- Filesystem SBOMs.
- External SBOM uploads.
- SBOM comparison.
- SBOM history.
- SBOM export.
Persist normalized package information.

Do not require scanning every repository from scratch to identify changes.
8. Vulnerability Intelligence
This is one of TORQ's most important differentiators.

Build a continuously updated intelligence layer.

It should collect, normalize, correlate and evaluate security information from multiple sources.

The result should be an actionable security intelligence feed.
Structured sources
Prioritize:
- OSV.dev.
- GitHub Advisory Database.
- NVD.
- CISA KEV.
- FIRST EPSS.
- OpenSSF.
- CERT advisories.
- Vendor security advisories.
- Package ecosystem security advisories.
- GitHub Security Advisories.
- Linux distribution security feeds.
- Container vendor advisories.
- Relevant security research publications.
Research APIs, licensing, update frequency, rate limits and data formats.

Prefer official APIs and machine-readable feeds.

Cache and normalize results.

Do not make the entire system dependent on a single external data provider.
Community and emerging intelligence
Include a separate intelligence collection layer for emerging reports.

Potential sources:
- X/Twitter.
- Security researchers.
- Security company blogs.
- GitHub security discussions.
- GitHub issue reports.
- Hacker News.
- Reddit security communities.
- Exploit-DB.
- Packet Storm.
- Security mailing lists.
- RSS feeds.
- Vendor blogs.
- Research papers.
- Relevant vulnerability disclosure platforms.
Use official APIs, RSS, public feeds and permitted integrations.

Do not bypass authentication, access controls, paywalls or platform restrictions.

X must be optional because API access may introduce usage costs.

Allow administrators to configure API credentials and usage budgets.
Intelligence record
Each intelligence item should contain:
- Title.
- Summary.
- Original source.
- Source URL.
- Author or publisher.
- Publication date.
- Discovery date.
- Relevant CVE or advisory identifiers.
- Affected packages.
- Affected ecosystems.
- Affected versions.
- Exploit information.
- Technical evidence.
- References.
- Confidence.
- Severity.
- Relevance to connected repositories.
- Processing status.
- Related intelligence records.
Preserve the original source and evidence.

AI-generated summaries must never replace original source material.

Distinguish confirmed facts from speculation and unverified community reports.
9. Intelligence Correlation and Prioritization
A simple severity number is not enough.

TORQ should create a contextual risk assessment.
Severity
Normalize severity from available sources.

Support:
- CVSS.
- Critical.
- High.
- Medium.
- Low.
- Informational.
Preserve original scores and source identifiers.
Exploitability
Evaluate:
- CISA KEV inclusion.
- EPSS.
- Public exploit availability.
- Active exploitation reports.
- Exploit maturity.
- Attack complexity.
- Required privileges.
- Exposure conditions.
Do not claim an exploit is active without credible evidence.
Project relevance
Evaluate whether the affected package is:
- Actually installed.
- Directly used.
- Transitively introduced.
- Present only in development dependencies.
- Present in production images.
- Included in deployed artifacts.
- Reachable through known dependency paths.
Where supported, use call graph or reachability information.

Do not equate package presence with exploitability.
Prioritization
Create an explainable priority model.

Potential dimensions:
- Technical severity.
- Exploit probability.
- Active exploitation.
- Package reachability.
- Production exposure.
- Repository criticality.
- Dependency depth.
- Fix availability.
- Confidence of evidence.
Provide transparent reasoning.

Users must be able to understand why an issue was prioritized.

Allow administrators to customize weights and policies.

Do not hide low-confidence findings inside high-confidence categories.
10. Emerging Threat Intelligence Feed
Create a dedicated product area:

Intelligence

This should feel like a continuously updated, focused security research feed rather than a generic news page.

It must be directly connected to the user's repositories and dependency inventory.
Intelligence dashboard
Display:
- Latest vulnerabilities.
- Newly disclosed CVEs.
- Exploitation reports.
- New malware packages.
- Supply-chain incidents.
- Suspicious package versions.
- Researcher disclosures.
- Important ecosystem changes.
- Emerging attack techniques.
- Relevant security advisories.
Each item should indicate whether it is relevant to the connected environment.
Relevance categories
- Directly affects your repositories.
- Affects an installed dependency.
- Affects a dependency ecosystem you use.
- Potentially relevant.
- General industry intelligence.
Intelligence filters
Support:
- Severity.
- Source.
- Ecosystem.
- Package.
- CVE.
- Repository.
- Date.
- Exploitation status.
- Confidence.
- Relevance.
- Processing status.
Intelligence detail page
Every item should have a full detail page.

Show:
- Original report.
- Structured summary.
- Timeline.
- Technical details.
- Affected versions.
- Relevant repositories.
- Related dependencies.
- Related vulnerabilities.
- Evidence.
- Source links.
- Confidence.
- Severity.
- Exploitation status.
- Available remediation.
- Agent analysis.
Users should be able to read the complete relevant source information when legally and technically available.

Do not fabricate source content.
Intelligence actions
Allow users to:
- Mark as reviewed.
- Assign to a team.
- Create an issue.
- Create a remediation task.
- Trigger a scan.
- Request agent analysis.
- Create a pull request.
- Ignore with a reason.
- Subscribe to updates.
- Export a report.
11. AI and Agentic Workflows
Agents should be first-class participants.

TORQ should be useful even without AI, but AI should make it dramatically more efficient.

Do not make the product a chatbot interface.
Agent capabilities
Agents should be able to:
- Inspect repositories.
- Read dependency manifests.
- Analyze lockfiles.
- Investigate vulnerabilities.
- Read intelligence reports.
- Compare affected versions.
- Identify dependency paths.
- Analyze changelogs.
- Investigate breaking changes.
- Recommend remediation.
- Propose version upgrades.
- Execute tests.
- Generate remediation reports.
- Open pull requests.
- Verify fixes.
Agent providers
Support configurable integrations for:
- OpenAI Codex.
- Claude Code.
- OpenCode.
- Gemini CLI.
- Aider.
- Custom agent executables.
- External agent services.
Do not hardcode a specific AI provider.
Agent tasks
Examples:
- Analyze this CVE across all connected repositories.
- Identify whether this package is reachable from production code.
- Investigate whether an exploit applies to our usage.
- Find the safest available upgrade.
- Review the breaking changes between versions.
- Prepare a pull request.
- Explain why this package is risky.
- Investigate this emerging supply-chain report.
- Verify whether a remediation resolved the vulnerability.
Agent lifecycle
1. User or policy creates a task.
2. TORQ retrieves authorized context.
3. TORQ creates an isolated workspace.
4. A worker provisions execution.
5. The selected agent receives the task.
6. The agent analyzes relevant information.
7. The agent proposes an action.
8. Tests and verification execute.
9. Results are collected.
10. A pull request or report is created.
11. Human review is performed where required.
Agent dashboard
Display:
- Agents.
- Providers.
- Status.
- Active tasks.
- Queue.
- Execution history.
- Findings investigated.
- Remediation proposals.
- Pull requests created.
- Success and failure.
- Execution duration.
- Resource usage.
Agent safety
Agents must use scoped credentials.

Implement:
- Repository-specific permissions.
- Task-specific credentials.
- Execution timeouts.
- Resource limits.
- Isolated workspaces.
- Network policies.
- Secret handling.
- Audit logs.
- Cancellation.
- Human approval requirements.
Agents must not have unrestricted repository write or merge access by default.

AI-generated security conclusions must be clearly distinguished from verified scanner results.
12. MCP and CLI
TORQ must be designed for use by humans and coding agents.
MCP server
Provide an official MCP server.

Suggested package:

@torq/mcp

Tools should support:
- List connected repositories.
- Inspect dependency inventory.
- Search packages.
- Read vulnerability findings.
- Search intelligence.
- Read full intelligence records.
- Analyze project risk.
- Compare package versions.
- Trigger scans.
- Create remediation tasks.
- Inspect agent results.
- Open pull requests.
- Retrieve project reports.
MCP responses must be structured, concise and token-efficient.

Enforce the same permissions as the web interface.

Provide documentation for popular MCP-compatible clients.
CLI
Create an official CLI:

torq

Suggested commands:
torq auth login

torq projects list
torq projects inspect my-project

torq deps list
torq deps outdated
torq deps graph

torq scan run my-project
torq scan status my-project
torq scan results my-project

torq vulnerabilities list
torq vulnerabilities show CVE-2026-0000

torq intelligence feed
torq intelligence show <id>

torq sbom generate my-project
torq sbom export my-project

torq updates list
torq updates create
torq updates apply

torq agents list
torq agents run --task <task>

torq report generate
Requirements:
- Human-readable output.
- JSON output.
- Stable exit codes.
- Non-interactive execution.
- Environment variables.
- Shell completion.
- Clear error messages.
- Authentication management.
- API version awareness.
A coding agent must be able to operate TORQ without browser automation.
13. Dashboard and User Experience
The dashboard is a major product differentiator.

Users should want to open TORQ regularly.

The interface must show the information that matters without forcing users through dozens of pages.

Reuse the KERN frontend architecture and visual conventions where appropriate.

Follow the tdvorak-fullstack skill.
Design direction
Study:
- KERN.
- Linear.
- Vercel.
- Sentry.
- Socket.
- GitHub.
- Grafana.
The result should be a distinctive TORQ design system.

Characteristics:
- Modern.
- Professional.
- Technical.
- Dense but readable.
- Responsive.
- Data-rich.
- Fast.
- Minimal.
- Strong visual hierarchy.
Avoid:
- Generic AI dashboard appearance.
- Excessive cards.
- Unnecessary gradients.
- Glassmorphism.
- Decorative illustrations.
- Emoji-based navigation.
- Excessive animations.
- Empty charts with no practical value.
Support light and dark themes.
Main navigation
Suggested navigation:
- Overview.
- Projects.
- Dependencies.
- Vulnerabilities.
- Intelligence.
- Updates.
- SBOM.
- Agents.
- Reports.
- Integrations.
- Settings.
Overview dashboard
The main dashboard should answer:
1. What is happening?
2. What is dangerous?
3. What needs attention?
4. What changed recently?
5. What can be fixed automatically?
6. What are agents doing?
7. Are all integrations healthy?
Display useful metrics:
- Connected projects.
- Total dependencies.
- Direct dependencies.
- Transitive dependencies.
- Outdated dependencies.
- Vulnerable dependencies.
- Critical and high-priority findings.
- Exploited vulnerabilities.
- Open remediation PRs.
- Failed scans.
- New intelligence.
- Agent activity.
- Recent updates.
Use meaningful charts:
- Vulnerability trends.
- Risk distribution.
- Dependency freshness.
- Findings by ecosystem.
- Risk by repository.
- Remediation progress.
- Scan activity.
Avoid metrics that look impressive but have no practical meaning.
Attention queue
Create a prioritized action queue.

Examples:
- Critical vulnerability with active exploitation.
- Vulnerable dependency with an available fix.
- Malicious package detected.
- Failed scan.
- Important intelligence item affecting a project.
- Update PR requiring review.
- Agent task requiring approval.
Each item should explain why it needs attention.

Provide quick actions.
Project overview
Every connected project should have its own overview.

Show:
- Repository metadata.
- Default branch.
- Provider.
- Last synchronization.
- Last scan.
- Dependency count.
- Risk score.
- Vulnerabilities.
- Outdated dependencies.
- Recent updates.
- Intelligence relevance.
- Active agent tasks.
- SBOM status.
- Integration health.
Dependency details
A dependency detail page should show:
- Version.
- Latest version.
- Ecosystem.
- License.
- Dependency paths.
- Affected projects.
- Vulnerabilities.
- Package risk.
- Release history.
- Update availability.
- Changelog.
- Recommended action.
The dashboard should connect all these concepts rather than presenting disconnected datasets.
14. Architecture and Data Model
Use a modular architecture.

Avoid premature microservices.

A modular monolith with isolated scanning and agent workers is a sensible starting point.
Core domains
- Identity.
- Users.
- Organizations.
- Connections.
- Projects.
- Repositories.
- Dependencies.
- Dependency graphs.
- Packages.
- Vulnerabilities.
- Advisories.
- Intelligence.
- Scans.
- SBOMs.
- Updates.
- Remediation.
- Agents.
- Tasks.
- Integrations.
- Notifications.
- Policies.
- Audit events.
Data principles
Maintain normalized canonical entities.

Avoid storing the same vulnerability or package separately for every repository.

Model relationships explicitly.

Keep raw source data where appropriate for traceability.

Preserve historical records.

Support incremental updates.

Make scan results reproducible.

Track scanner and vulnerability database versions.

Use idempotent ingestion.

Ensure multiple sources can refer to the same underlying advisory without creating duplicate findings.
Suggested technical direction
Use KERN's existing architecture as the starting point where suitable.

Do not choose technologies before inspecting KERN.

Preferred principles:
- Strongly typed backend.
- Modern TypeScript frontend.
- PostgreSQL for persistent data.
- Redis only where justified.
- Background workers.
- OCI-compatible execution.
- REST API.
- OpenAPI.
- MCP.
- CLI.
- Docker Compose.
- S3-compatible storage where needed.
Do not introduce a new technology solely because it is fashionable.

Document every significant architecture decision.
15. Worker and Execution Architecture
Scanning and dependency updates must not block the main web application.

Create a reliable background execution system.

Jobs may include:
- Repository synchronization.
- Dependency discovery.
- SBOM generation.
- Vulnerability scanning.
- Advisory ingestion.
- Intelligence processing.
- Update generation.
- Agent execution.
- Report generation.
Each job should have:
- Unique ID.
- Type.
- Project.
- Status.
- Priority.
- Start time.
- Completion time.
- Duration.
- Retry count.
- Logs.
- Artifacts.
- Error information.
Support:
- Queues.
- Retries.
- Timeouts.
- Cancellation.
- Scheduling.
- Concurrency limits.
- Worker health.
- Dead-letter handling.
- Job deduplication.
Allow administrators to configure resource limits.

Scanning large repositories should not degrade dashboard responsiveness.
16. Security Requirements
Security is not an optional feature of TORQ.

TORQ will process untrusted source code, packages, metadata, container images and external reports.

Treat all of these as untrusted input.
Mandatory protections
- Secure authentication.
- Role-based authorization.
- Repository-level access control.
- GitHub App token scoping.
- Webhook signature verification.
- Secret encryption.
- Secure API token storage.
- Rate limiting.
- Audit logging.
- CSRF protection.
- XSS prevention.
- SQL injection protection.
- SSRF protection.
- Dependency scanning.
- Container isolation.
- Network restrictions.
- Safe archive extraction.
- Resource limits.
- Log redaction.
- Secure defaults.
Supply-chain security
Validate external packages and artifacts.

Avoid executing package installation scripts during simple inventory operations.

Do not execute untrusted repository code inside the application server.

Use isolated workers.

Restrict network access where possible.

Avoid leaking Git credentials into scanner processes.
False positives and evidence
Never silently discard findings.

Allow:
- Suppression.
- Expiration.
- Justification.
- Risk acceptance.
- False-positive marking.
- VEX statements.
- Policy exceptions.
Every suppression should be auditable.
17. Policies and Automation
TORQ should support configurable policies.

Examples:
- Critical vulnerabilities must be addressed immediately.
- Known exploited vulnerabilities always require attention.
- Major dependency updates require approval.
- Patch updates can be automatically proposed.
- Development-only dependencies use a different priority.
- Production packages must have acceptable licenses.
- Packages with suspicious behaviour require review.
- Repositories must have recent SBOMs.
- Security scans must pass before merging.
Allow policies at:
- Instance.
- Organization.
- Project.
- Ecosystem.
- Dependency.
Support policy testing and explain why a policy was triggered.

Do not create a complicated policy language prematurely.

Start with a structured, versioned configuration format.
18. Notifications and Reporting
Support:
- In-app notifications.
- Email.
- Webhooks.
- Slack.
- Discord.
- Generic notification providers.
Allow users to subscribe to:
- Critical vulnerabilities.
- Relevant new intelligence.
- Dependency updates.
- Failed scans.
- Agent task completion.
- Policy violations.
Avoid notification fatigue.

Group related findings.

Support daily and weekly summaries.

Generate reports:
- Project security report.
- Organization security report.
- Dependency inventory.
- Vulnerability report.
- SBOM.
- Remediation status.
- License report.
- Intelligence report.
Support machine-readable exports.
19. Multi-Platform and Extensibility
TORQ must not become a GitHub-only product.

Use provider adapters and scanner adapters.
Git providers
Support the common provider abstraction.
Scanner providers
Allow external scanner engines to be added without modifying core vulnerability logic.
Intelligence providers
Create a provider SDK for external sources.

Each source should declare:
- Provider ID.
- Version.
- Authentication requirements.
- Rate limits.
- Data format.
- Update strategy.
- Supported identifiers.
- Licensing constraints.
- Health status.
Extensions
Eventually support third-party extensions.

Prefer external or sandboxed integrations over arbitrary code execution in the main application.

Version all public interfaces.
20. Deployment and Operations
TORQ must be genuinely self-hostable.

Provide:
- Docker Compose.
- Standalone deployment where practical.
- Reverse proxy support.
- HTTPS.
- PostgreSQL.
- Local storage.
- S3-compatible storage.
- Backup.
- Restore.
- Upgrade.
- Health checks.
- Structured logs.
- Metrics.
- Resource monitoring.
A small personal installation should not require a large Kubernetes cluster.

Provide a clear deployment profile for:
- Personal use.
- Small team.
- Medium organization.
- Larger deployment.
Allow scanning workers to scale independently.

Document expected CPU, RAM and storage requirements.

Provide an installation wizard and useful health diagnostics.
21. Licensing and Open-Source Strategy
TORQ must be a genuinely open-source project.

Investigate licenses before integrating dependencies.

Do not assume all popular security projects are licensed identically.

Document:
- Main application license.
- Third-party dependencies.
- Embedded tools.
- External scanner distribution.
- Commercial API dependencies.
- Data source licensing.
- Trademark considerations.
- Attribution requirements.
Do not copy incompatible code.

Prefer established open-source engines with compatible distribution models.

Avoid creating artificial restrictions on self-hosted users.

The project should remain independently usable without the developer's hosted services.
22. Roadmap and Delivery Phases
Do not implement the entire product in one enormous change.

Build in measurable phases.
Phase 0 \u2014 Discovery and foundation
- Locate and inspect KERN.
- Read tdvorak-fullstack.
- Research competitors.
- Research scanner engines.
- Perform license analysis.
- Establish TORQ architecture.
- Identify reusable components.
- Create product documentation.
- Establish repository and build process.
Deliverable: documented architecture and working foundation.
Phase 1 \u2014 Connections and dashboard
- TORQ identity.
- Design system.
- Global navigation.
- GitHub App integration.
- Repository discovery.
- Connection management.
- Project dashboard.
- Webhooks.
- Background job infrastructure.
Deliverable: users can connect repositories and see synchronization status.
Phase 2 \u2014 Dependency intelligence
- Dependency discovery.
- Package inventory.
- Dependency graph.
- Initial scanner integration.
- Vulnerability normalization.
- Scan history.
- Project risk overview.
Deliverable: users can understand what their projects depend on and what is vulnerable.
Phase 3 \u2014 Dependency updates
- Renovate integration.
- Update policies.
- Update dashboard.
- Pull request creation.
- CI status.
- Grouped updates.
- Scheduling.
Deliverable: TORQ can manage real dependency updates.
Phase 4 \u2014 Intelligence layer
- Advisory ingestion.
- OSV.
- GitHub Advisory Database.
- NVD.
- CISA KEV.
- EPSS.
- RSS and research sources.
- Community intelligence.
- Correlation.
- Relevance matching.
- Prioritized intelligence feed.
Deliverable: TORQ can inform users about emerging threats relevant to their projects.
Phase 5 \u2014 Agentic workflows
- Agent integrations.
- Scoped credentials.
- MCP server.
- CLI.
- Isolated execution.
- Agent investigation.
- Remediation proposals.
- Pull request generation.
- Audit history.
Deliverable: agents can investigate and remediate dependency and security issues.
Phase 6 \u2014 Enterprise and ecosystem
- Policies.
- Organization management.
- Reports.
- Advanced integrations.
- Multi-provider support.
- Extension SDK.
- Advanced analytics.
- Scaling improvements.
- Security audits.
Deliverable: production-ready platform for teams and organizations.
23. Context-Window and Multi-Agent Continuity
The development environment has a limited context window.

Do not rely on conversation history as the only source of project knowledge.

Create durable documentation immediately.

Maintain these files:
- AGENTS.md \u2014 instructions for future coding agents.
- README.md \u2014 project introduction and setup.
- docs/product/vision.md \u2014 product philosophy and scope.
- docs/product/requirements.md \u2014 functional requirements.
- docs/architecture/overview.md \u2014 architecture.
- docs/architecture/data-model.md \u2014 domain model.
- docs/architecture/integrations.md \u2014 integrations.
- docs/architecture/kern-reuse-analysis.md \u2014 KERN reuse.
- docs/architecture/security.md \u2014 security architecture.
- docs/architecture/decisions/ \u2014 architecture decision records.
- docs/research/competitive-analysis.md \u2014 competitors.
- docs/research/technology-landscape.md \u2014 technology research.
- docs/research/licensing.md \u2014 licensing.
- docs/roadmap.md \u2014 roadmap.
- docs/implementation-status.md \u2014 actual implementation status.
- docs/development/next-agent.md \u2014 handoff for the next agent.
Required continuity behaviour
At the end of each substantial work session:
1. Update implementation status.
2. Record completed work.
3. Record remaining work.
4. Record known issues.
5. Record failed tests.
6. Record relevant architecture decisions.
7. Record the next recommended task.
8. Update the next-agent handoff.
Never mark a feature complete when only its frontend exists.

Never claim an integration works when only its configuration UI exists.

Use explicit implementation states:
- Planned.
- Investigated.
- Designed.
- Implemented.
- Tested.
- Production-ready.
Keep these distinctions accurate.

When the context window becomes constrained, finish the current coherent task, save the project state, and leave a useful continuation document.

Do not waste context repeatedly rereading unchanged documentation.
24. Engineering Rules
Mandatory development standards
Follow the tdvorak-fullstack skill.

Follow the established KERN conventions where applicable.
- Inspect before editing.
- Reuse existing code.
- Avoid unnecessary dependencies.
- Avoid duplicated logic.
- Keep changes focused.
- Use clear domain boundaries.
- Write meaningful tests.
- Preserve existing functionality.
- Maintain accessibility.
- Document architectural decisions.
- Keep the application responsive.
- Handle errors explicitly.
- Use secure defaults.
Subagents
Use a maximum of two additional subagents.

Useful independent tasks:
- Competitor and architecture research.
- KERN reuse investigation.
- Security review.
- Frontend design review.
- Scanner ecosystem assessment.
The main agent owns integration and final decisions.

Do not allow multiple agents to modify the same files without coordination.
Git rules
- Commit completed, coherent changes.
- Use meaningful commit messages.
- Do not push.
- Do not force-push.
- Do not rewrite existing user history.
- Do not overwrite unrelated work.
- Preserve existing uncommitted changes.
- Never commit secrets.
- Never delete project files without understanding their purpose.
25. Immediate First Assignment
Do not immediately attempt to build every feature.

Your first assignment is to understand the environment and establish a reliable foundation.
Task 1 \u2014 Inspect the workspace
Identify:
- Current working directory.
- Existing repositories.
- Local KERN repository.
- Existing TORQ repository, if one already exists.
- Git status.
- Build tools.
- Installed dependencies.
- Existing documentation.
- Available development services.
Do not create a new repository before checking whether one already exists.
Task 2 \u2014 Read the required skill
Find and read the complete tdvorak-fullstack skill.

Record its important engineering conventions in your implementation notes.
Task 3 \u2014 Investigate KERN
Inspect the actual local source code.

Produce a KERN reuse report.

Identify the exact files and modules that can be reused or adapted.

Do not copy code blindly.
Task 4 \u2014 Competitive research
Inspect the mandatory reference projects.

Produce a feature comparison and technical assessment.

Identify which functionality should be integrated rather than rewritten.
Task 5 \u2014 Architecture
Design TORQ's initial architecture.

Define:
- Core domains.
- Data model.
- Git provider abstraction.
- Scanner abstraction.
- Intelligence provider abstraction.
- Background execution.
- Dependency inventory.
- Vulnerability normalization.
- Dashboard structure.
- Security boundaries.
Document important trade-offs.
Task 6 \u2014 First working implementation
After the investigation, implement a coherent first milestone.

The initial preview should include:
- TORQ application identity.
- Working application shell.
- Global navigation.
- Dashboard foundation.
- Project connection architecture.
- GitHub App setup flow, reusing KERN patterns where appropriate.
- Background job foundation.
- Initial project data model.
- Health and integration status.
If the existing KERN architecture already contains suitable implementations, adapt and reuse them.

Do not create non-functional placeholder buttons.

Do not fake repository connections or scan results.

Clearly label unfinished capabilities.
Task 7 \u2014 Validate
Run:
- Backend tests.
- Frontend tests.
- Build checks.
- Type checks.
- Linting.
- Database migration checks.
- Relevant integration tests.
Document results accurately.

Commit the completed work locally.

Do not push.
26. Definition of Success
TORQ should eventually become a platform where a developer can:
1. Install TORQ on their own infrastructure.
2. Connect GitHub, GitLab or another supported Git provider.
3. Discover dependencies across all connected repositories.
4. Understand the dependency graph.
5. See available updates.
6. Continuously monitor vulnerabilities.
7. Discover emerging security threats.
8. Understand which threats actually affect their projects.
9. Prioritize issues based on explainable risk.
10. Let agents investigate findings.
11. Generate safe remediation pull requests.
12. Review all actions from a comprehensive dashboard.
13. Integrate TORQ into existing development workflows.
14. Operate the platform entirely through APIs, CLI and MCP if desired.
It must be useful without AI, but significantly more powerful with agents.

It must be useful without external paid APIs, but extensible when users choose to connect them.

It must be easy to install, easy to understand, and powerful enough for serious production environments.

TORQ should not merely tell developers that something is vulnerable. It should tell them what is affected, why it matters, how confident the evidence is, what to do next, and help them safely fix it.
Final instruction
Begin with discovery.

Read the tdvorak-fullstack skill.

Inspect the local KERN source code.

Research the existing dependency and security ecosystem.

Identify what can be reused.

Make architecture decisions based on evidence rather than assumptions.

Build TORQ incrementally.

Prioritize real functionality, security, performance, excellent UX and long-term maintainability.

The objective is to create an independently usable, genuinely open-source alternative to the dependency management and software supply-chain security products available today.

Build TORQ as a product that we would actually want to use every day.
My final architectural recommendations
There are five decisions I would particularly insist on before implementation.

1. Don't build a new Renovate. Integrate Renovate as the first update engine. Spend engineering effort on the orchestration, unified inventory, policies, experience and intelligence that Renovate does not aim to provide as a complete platform.

2. Don't build a new Trivy or Grype. Integrate established scanners, normalize their output and make the combined result much more useful.

3. Make intelligence a separate first-class subsystem. This is where TORQ could become genuinely distinctive. A security report should automatically connect to affected packages, versions and repositories, not just appear in a news feed.

4. Keep the default product completely usable for free. Paid APIs, AI models and commercial intelligence providers should be optional adapters. Don't let their absence break core functionality.

5. Treat KERN as an engineering asset, not a dependency. Reuse the proven connection, webhook, dashboard, worker and operational patterns, but make TORQ independently deployable.

One final practical detail: before publishing the name publicly, verify the TORQ name against existing software products, package namespaces, domains and trademarks. The name is selected for the project direction, but availability has not been established.
