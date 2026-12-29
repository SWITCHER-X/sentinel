# SENTINEL — Lineage EDR

Self-hosted, single-node Linux endpoint detection and response built on eBPF process lineage. Ships two processes: a **hub** (collector + web console) and an **agent** that reports executions, connections, file access, and blocked lineages.

---

## Users

System administrators, security engineers, and developers who run their own infrastructure. They install it themselves, keep it on their own network, and are the only operators. **Not** a managed SOC with shifts and handoffs.

---

## Jobs

SENTINEL is built around three jobs, in priority order:

### 1. Triage (primary)
Scan a live feed and spot what matters in seconds: what ran, how bad it is, and whether enforcement acted.

The console's primary surface is the event feed — not a cockpit of gauges. Every row is one event with time, severity, process, context, and a lineage id. Operators filter by severity, host, or time range and drill in with `J`/`K`/`Enter`.

### 2. Investigate
Open one event and understand the chain: rule, lineage, parent, pid, host, argv, MITRE technique.

Press `I` to enter investigation mode: rule/pid/lineage columns appear, a lineage graph pane opens, and an inspector shows the process tree, event history, MITRE chips, and block/trust/trust actions.

### 3. Respond
Switch learn/enforce, block a lineage, export evidence, audit.

From the inspector: block (kills the tree, remembered across restarts), trust (suppresses alerts), export (JSON evidence), or generate an incident report (Markdown). Every admin action is audited.

---

## Scene

Night on-call. Dark room, long sessions, one monitor, low ambient light. The console is glanced at, not read start to finish. **Dark is the default theme** and must stay low-glare; light theme exists for daytime handoff.

---

## Tone

Precise, calm, evidence-first. It states facts and shows its work. No hype, no gamification, no alarms that shout. Severity is information, not decoration.

---

## Anti-references

- Neon-on-black "hacker movie" terminals, glowing edges, scanlines, matrix rain, decorative cyber motifs.
- Cockpit dashboards where gauges and sparklines outrank the event list.
- Marketing gradients, glass panels, hero metric tiles.
- Anything that makes an operator hesitate about what is interactive.

---

## Principles

1. **Signal first:** severity and process legible in under a second.
2. **Progressive disclosure:** a calm default that expands into forensic detail.
3. **Every claim traceable to evidence** (rule id, lineage, pid, argv, host).
4. **Keyboard-first, pointer-friendly, no hidden gestures.**
5. **Self-hosted by default:** no external font/CDN dependency, works offline.

---

## Platform

web (vanilla JS, no build step, no new dependencies).

---

## Constraints

- Functionality may not be removed, only revealed differently.
- The hub API and dashboard module contract stay unchanged.
- Single-page vanilla JS.

---

## User flows

### Triage flow

```
Open console → scan feed → filter by severity/host → click a suspicious row →
press I → read rule + pid + lineage + argv → decide: block / trust / ignore →
export evidence if needed → mark incident open/acknowledged/closed
```

### Investigate flow

```
From feed: click lineage id → inspector opens → process tree → event history →
MITRE techniques → rule that fired → host + parent chain → graph view for
visual context → decide response action
```

### Respond flow

```
From inspector: Block lineage → SIGKILL tree + kernel map (enforce) or record
intent (learn) → incident auto-generated → download Markdown report → audit
trail records who, when, what → review in audit panel
```

---

## Non-goals

- No Windows/macOS agent.
- No network-wide correlation across hosts.
- No managed cloud or SaaS control plane.
- No file-at-rest antivirus; SENTINEL observes behavior at runtime.
- Rules are heuristic and need per-host tuning (learn mode + trust exist for this).
- The agent runs as root by necessity (eBPF requires `CAP_BPF`/`CAP_SYS_ADMIN`).

---

## Platform & constraints

- **Platform:** web console + Python agent + eBPF CO-RE sensor.
- **Single-page vanilla JS**, no build step, no new dependencies.
- API and dashboard contracts are stable; changes are additive.
