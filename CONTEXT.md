# CloudWarden

Monitors cloud workloads for cost, quota, and reliability anomalies, investigates root causes with an operator over ChatOps, and produces human-approved GitOps remediations.

## Language

**Tenant**:
An isolated operator or team account registered in CloudWarden that owns its encrypted external connections, monitored Targets, approver allowlist, and AI budget cap.
_Avoid_: User, org, workspace, account

**Target**:
A monitored cloud workload paired with its source repository and operational budgets.
_Avoid_: Project, app, workload, service

**Target Config**:
The declarative policy file owned by a Target's repository specifying budgets, custom telemetry mappings, and protected paths.
_Avoid_: Manifest, settings, monitor config

**Finding**:
A single deterministically detected cost, quota, or reliability anomaly on a Target, backed by quantitative evidence.
_Avoid_: Alert, anomaly, event, issue

**Incident**:
An active investigation and conversation lifecycle tracking one deduplicated anomaly scope on a Target until resolved or dismissed.
_Avoid_: Thread, ticket, session, case

**Proposal**:
A structured remediation plan presenting root cause, intended file changes, and estimated impact, awaiting operator approval before any repository write occurs.
_Avoid_: Fix, patch, recommendation, PR

**Protected Path**:
A file or directory pattern declared by a Target that CloudWarden is forbidden to modify in a pull request, forcing remediation to downgrade to an advisory issue.
_Avoid_: Restricted file, locked path, ignore list

**Channel**:
A messaging transport through which CloudWarden delivers notifications, conducts incident conversations, and receives operator approvals.
_Avoid_: Bot, integration, chat UI, transport

**Rate Card**:
A versioned schedule of published cloud unit prices and plan allowances used to estimate spend and quota runway from raw usage metrics.
_Avoid_: Pricing API, billing table, cost config
