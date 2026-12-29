---
title: Home
layout: default
nav_order: 1
description: "AI guardrails platform — input safety, output validation, and agentic security with multi-tenant policy enforcement."
permalink: /
---

<div class="hero">
  <span class="hero__eyebrow">Production AI Guardrails</span>
  <h1 class="hero__title">Security for every LLM call.</h1>
  <p class="hero__subtitle">
    LLM Shield sits between your application and your LLM. Inspects inputs, enforces policies,
    scans outputs, and secures agentic tool-calling workflows — with per-tenant isolation,
    runtime audit, and compliance mappings out of the box.
  </p>
  <div class="hero__cta">
    <a href="{{ '/start/' | relative_url }}" class="btn btn-primary">Get started →</a>
    <a href="{{ '/quickstart/' | relative_url }}" class="btn">Run it yourself</a>
    <a href="{{ '/faq/' | relative_url }}" class="btn">Read the FAQ</a>
    <a href="https://github.com/sundi133/llm-shield" class="btn">View on GitHub</a>
  </div>
</div>

<div class="stats">
  <div class="stats__item">
    <div class="stats__number">19</div>
    <div class="stats__label">Guardrails</div>
  </div>
  <div class="stats__item">
    <div class="stats__number">13</div>
    <div class="stats__label">Industry suites</div>
  </div>
  <div class="stats__item">
    <div class="stats__number">~24K</div>
    <div class="stats__label">Red-team prompts</div>
  </div>
  <div class="stats__item">
    <div class="stats__number">&lt;250ms</div>
    <div class="stats__label">Inspection budget</div>
  </div>
</div>

## Why LLM Shield

<div class="feature-grid">
  <div class="feature-card">
    <span class="feature-card__icon">🛡️</span>
    <h3>Defense in depth</h3>
    <p>22 guardrails across input safety, output quality, and agentic security — composed into a two-tier parallel pipeline.</p>
  </div>
  <div class="feature-card">
    <span class="feature-card__icon">🏢</span>
    <h3>Built for multi-tenant</h3>
    <p>Per-tenant policies, rate limits, quotas, and audit logs persisted in Redis. Drop-in for SaaS or enterprise.</p>
  </div>
  <div class="feature-card">
    <span class="feature-card__icon">⚡</span>
    <h3>Fast where it matters</h3>
    <p>CPU guardrails run first under a 250ms budget. LLM-based checks fire only when needed.</p>
  </div>
  <div class="feature-card">
    <span class="feature-card__icon">🤖</span>
    <h3>Agent-native security</h3>
    <p>Role-based tool authorization, MCP server validation, data taint tracking, and goal-drift detection.</p>
  </div>
  <div class="feature-card">
    <span class="feature-card__icon">📋</span>
    <h3>Compliance-ready</h3>
    <p>Mappings for NIST AI RMF, OWASP LLM Top 10, and ISO 42001 — ship audits, not spreadsheets.</p>
  </div>
  <div class="feature-card">
    <span class="feature-card__icon">🔌</span>
    <h3>Framework agnostic</h3>
    <p>LangChain, CrewAI, OpenAI SDK, Anthropic, or a plain OpenAI-compatible HTTP gateway — wire it in once.</p>
  </div>
</div>

## What do you want to protect?

| You want to protect | Start here |
|---|---|
| An AI app or agent you build | [Start here (cloud)]({{ "/start/" | relative_url }}) |
| Laptops: what people put into ChatGPT, Claude, Copilot and other AI tools | [Protect laptops]({{ "/endpoint/" | relative_url }}) |
| A website or API, from AI agents | [Detect AI agents]({{ "/agent-detection/" | relative_url }}) |

No workspace yet? [Create one]({{ "/self-serve-signup/" | relative_url }}).

## Where to start

| If you want to… | Go to |
|---|---|
| Spin it up in 5 minutes | [Quickstart]({{ "/quickstart/" | relative_url }}) |
| Try it on a laptop with no GPU | [Test the guardrails container locally]({{ "/local-test-remote-model/" | relative_url }}) |
| Understand how it answers common buyer questions | [FAQ]({{ "/faq/" | relative_url }}) |
| See every endpoint | [API Reference]({{ "/api-reference/" | relative_url }}) |
| Pick the right deployment shape | [Installation Guide]({{ "/installation-guide/" | relative_url }}) |
| Run on-prem with HA | [On-Premises Deployment]({{ "/on-premises-deployment-guide/" | relative_url }}) |
| Wire up agents (LangChain / CrewAI / OpenAI) | [Agentic Integration]({{ "/agentic-integration-guide/" | relative_url }}) |
| Use Shield in your IDE (Cursor / Claude / VS Code) | [Connect Shield to Your IDE]({{ "/connect-your-ide/" | relative_url }}) |
| Use your existing IdP (Okta / Entra / Google) | [Identity Provider Interoperability]({{ "/idp-interoperability/" | relative_url }}) |
| Add guardrails at your AI gateway (LiteLLM / Portkey / Kong) | [AI Gateway & Proxy Interoperability]({{ "/ai-gateway-interoperability/" | relative_url }}) |
| Add Shield to a LiteLLM proxy with config only | [LiteLLM guardrail (config only)]({{ "/litellm-generic-guardrail/" | relative_url }}) |
| Stop data leaking into web AI (ChatGPT / Gemini / Claude) | [Edge Fast-Path (Browser DLP)]({{ "/edge-fast-path/" | relative_url }}) |
| Lock down where agents run (OpenShell, Kubernetes, Cilium, Squid) from one profile | [Infrastructure Guardrails]({{ "/infra-guardrails/" | relative_url }}) |
| Stop Claude Code on laptops from encrypting files, reading credentials or writing outside the project | [Claude Code guardrails]({{ "/claude-code-runtime-guardrails/" | relative_url }}) |
| Roll Shield checks out to every developer laptop running Claude Code or Cowork, so developers cannot switch them off | [Claude Code rollout for production]({{ "/claude-code-production-rollout/" | relative_url }}) |
| Check GitHub Copilot's agent in VS Code and Copilot CLI on every laptop, with the same policies as Claude Code | [GitHub Copilot rollout]({{ "/copilot-hooks-rollout/" | relative_url }}) |
| Check OpenCode on every laptop, before each tool call, after it and on each prompt, with the same policies as Claude Code | [OpenCode rollout]({{ "/opencode-hooks/" | relative_url }}) |
| Pilot and roll out the device agent, browser extension and coding-agent hooks on Windows and Mac, end to end (a free Intune trial is enough to test) | [Endpoint runbook for SecOps]({{ "/endpoint-secops-runbook/" | relative_url }}) |
| New here: sign up on Votal's cloud, make a key, screen your first prompt and pick how to connect | [Start here (cloud)]({{ "/start/" | relative_url }}) |
| Create a workspace yourself and get an API key, or switch self-serve sign-up on as an operator | [Sign up and get an API key]({{ "/self-serve-signup/" | relative_url }}) |
| Give a partner a webhook URL and see each delivery exactly as it arrived, with credentials masked | [Receive a partner's webhooks]({{ "/webhook-inbox/" | relative_url }}) |
| Stop agents moving data between apps (Drive to public GitHub, CRM to external mail) | [Cross-App Flow Control]({{ "/cross-app-flow-control/" | relative_url }}) |
| Enforce MCP tool allowlists at runtime (not just client-side) | [MCP Runtime Enforcement]({{ "/mcp-runtime-enforcement/" | relative_url }}) |
| Plan an enterprise rollout / cover agents you didn't build | [Enterprise Integration Architecture]({{ "/enterprise-integration-architecture/" | relative_url }}) |
| Build a feature the right way (spec-first) | [Spec Template (how we build)]({{ "/spec-template/" | relative_url }}) |
| Map to NIST / OWASP / ISO controls | [Compliance Mapping]({{ "/compliance-mapping/" | relative_url }}) |

## Where it runs

**Managed cloud, self-hosted in your VPC, or fully on-prem / air-gapped — same
APIs, same guardrails, same policies.** Shield is a container you run wherever you
need it; nothing is locked to a hosted control plane.

| Model | Runs on | Guide |
|---|---|---|
| **Cloud / managed** | RunPod, Cloud Run, Fly, Render | [Quickstart]({{ "/quickstart/" | relative_url }}) |
| **Self-hosted (your VPC)** | your Kubernetes / VMs | [Installation Guide]({{ "/installation-guide/" | relative_url }}) |
| **On-prem / air-gapped** | RHEL + NVIDIA GPU, Docker Compose / K8s / OpenShift | [On-Premises Deployment]({{ "/on-premises-deployment-guide/" | relative_url }}) |

## Two container images

1. **Full Shield** (`Dockerfile`) — GPU worker with vLLM + all guardrails + admin portals
2. **Admin-only** (`Dockerfile.admin`) — Lightweight (~150 MB) portal + tenant APIs, no GPU. Runs anywhere (Cloud Run, Fly, Render, laptop).

Both share the same backend APIs and connect to the same Redis for tenant state.

```
┌─────────────┐   ┌──────────────────┐   ┌─────────────────┐
│  Tenant App │──▶│  Full Shield     │──▶│  Redis (Upstash │
│  (your AI)  │   │  (GPU worker)    │   │  or local)      │
└─────────────┘   └──────────────────┘   └─────────────────┘
                                                 ▲
                  ┌──────────────────┐           │
                  │  Admin Portal    │───────────┘
                  │  (lightweight,   │  Per-tenant policies,
                  │   runs anywhere) │  rate limits, audit log
                  └──────────────────┘
```

## License

[MIT](https://github.com/sundi133/llm-shield/blob/main/LICENSE)
