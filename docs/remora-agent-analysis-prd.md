# Remora product requirements | Agent-assisted network analysis

**Review draft v0.1 · 2026-12-27**

For product owners, Remora maintainers, and contributors to analytics and testing. This proposal awaits approval. It commits to no release or implementation order.

## 1. Product proposition

Users give an existing agent a local packet capture and a troubleshooting question. Remora computes results locally and lets the agent narrow the investigation. A reviewer can trace key numbers to frames, recompute them, and identify explanations that require more evidence.

**Can Remora reduce hand-written queries and unnecessary data transfer while preserving verifiability for the same user, agent, and capture?**

### Users and problems

| User | Job | Difficulty | Successful outcome |
|---|---|---|---|
| Application developer | Explain a slow request | Unfamiliar fields make connection delays easy to confuse with service time | See timing segments, affected connections, and gaps in visibility |
| Operator or home lab administrator | Explain a DNS spike | Repetition obscures event order and forwarders hide clients | Identify the window, visible sources, hypotheses, and next capture point |
| Network engineer | Verify and hand off a diagnosis | Prose is hard to reproduce and manual frame selection takes time | Recompute metrics from recorded queries and locate supporting frames |

### Existing capabilities and boundaries

The [Remora README](https://github.com/iceboundrock/remora#readme) describes typed Python fields, lazy queries, tshark filter pushdown, and optional DuckDB workspaces. The diagnostics, skills, reports, and interfaces below are proposals. Within the [M6 evaluation](https://github.com/iceboundrock/remora/issues/167), the [SeqFrame adapter](https://github.com/iceboundrock/remora/issues/180) requires a separate decision. Initial acceptance must pass without SeqFrame.

## 2. Scope

| Scope | Capabilities |
|---|---|
| Required | Local offline PCAP/PCAPNG, discovery, triage, structured queries, DNS and TCP diagnostics, evidence reports, replay records, privacy controls, independent evaluation |
| Initial interfaces | Python analysis API, JSON CLI, local stdio MCP, on-demand foundation and specialist skills |
| Extensions | Capture comparison, more protocols, ordered event analysis, recipes, isolated notebooks, visualizations |
| Excluded initially | Live capture, active probing, automatic network changes, remote multi-tenancy, arbitrary code execution, built-in chat, automatic capture uploads |

Core features require no model account or API key. The agent chooses what to investigate, proposes explanations, and writes the narrative. Remora validates fields, performs computations, controls access, records evidence, and exports results. Users decide which files to authorize, what to share, and whether to act.

## 3. Two required user journeys

### A. Why did hundreds of DNS requests appear in one second?

Given a capture near Pi-hole and a local time, establish time zone, coverage, and vantage point. Compare the target second with adjacent equal windows. Report request frames, distinct query combinations, matched responses, unmatched counts, and response codes. Drill down by visible source and query name.

If only the router is visible, explain why individual devices cannot be identified. Without upstream visibility, avoid claiming an upstream timeout. Specify where and when to capture next and which hypotheses that observation could distinguish.

**Illustrative excerpt from a fictional acceptance case**

> From 08:09:59 inclusive to 08:10:00 exclusive (UTC−08:00), we observed 360 DNS request frames against a median of 6 per second over the previous 60 complete seconds. All 360 came from one visible forwarder. Query Q1 reproduces the count. Frames 812, 819, and 833 illustrate repeated queries. The capture covers only the forwarder's egress. A simultaneous capture at LAN ingress could distinguish one retrying device from several clients querying together.

The three frames support spot checks. The full query must support the total.

### B. Where did a two-second application pause occur?

Compare slow connections with similar connections to the same service. Show SYN to SYN-ACK, handshake completion to first visible data segment, and gaps between directions. Highlight retransmission indications, zero windows, and overlap with the pause. Users can inspect frames, directions, and deltas for a selected stream.

Mark handshake duration unavailable for midstream captures. Describe only visible transport events for encrypted traffic. Attributing a direction change gap to server processing requires application-level correlation. A retransmission flag ratio alone cannot establish packet loss rate.

## 4. Initial functional requirements

| ID | Observable behavior | Acceptance |
|---|---|---|
| F01 | Open an authorized file and assess usability | Return identity, time range, link types, quality indicators, and unknowns. Distinguish empty files, corruption, and missing tshark with recovery guidance |
| F02 | Discover protocols, fields, and operations | Distinguish installed support from observed data. Reject unknown fields and type errors before scanning and suggest alternatives or discovery |
| F03 | Drill down from summaries | Support protocol mix, top conversations, time windows, projection, filtering, grouping, counts, and percentiles. Locate frames behind aggregates |
| F04 | Continue from an existing result | Keep large results locally with session-scoped IDs, stable pages, and explicit truncation. Deny expired and cross-session references |
| F05 | Compute DNS metrics | Support decoded plaintext UDP DNS. Match by direction, endpoints and ports, transaction ID, question name, type, and time constraints. Count ambiguity, repeats, unmatched events, and response errors separately |
| F06 | Compute TCP metrics | Show handshake, waits, retransmission indications, and zero windows by connection and direction. Record detection basis, denominators, and sample sizes. Preserve unknowns |
| F07 | Export and verify reports | Export Markdown and structured JSON. Trace key facts to inputs, queries, and evidence. Recompute in a fresh session with the same inputs and environment |
| F08 | Bound consumption and stop work | Limit time, result size, memory, and temporary disk use. Release subprocesses and temporary resources on cancellation. Label incomplete statistics |
| F09 | Reuse analyses across interfaces | Equivalent Python, CLI, and MCP requests agree on metrics, units, missing states, and evidence scope. Presentation, session IDs, and runtime may differ |
| F10 | Provide useful results with insufficient evidence | Separate facts, unknowns, explanations, counterevidence, and minimum further observations. Allow normal findings and inconclusive outcomes |

### Measurement rules

- Use half-open time windows, preserve original precision, and record time zone and width. Break timestamp ties by original frame number. Warn about unsynchronized interface clocks.
- Distinguish frames, field occurrences, transactions, and connections. Declare expansion rules for repeated fields. Report numerator and denominator. A zero denominator yields an unavailable ratio.
- Use only uniquely paired transactions for response latency. Include sample and exclusion counts, percentile method, and pairing parameters. Allow response searches beyond the measurement window and disclose search bounds to avoid false timeouts.
- State the baseline, threshold, and scope of anomaly claims. With insufficient baseline data, report observations only. Distinguish sampling, truncation, cache hits, and partial execution.

## 5. Agent interaction contract

### Skills

The foundation skill discovers capabilities and selects an interface. Triage checks capture quality, timing, and vantage point. DNS and TCP skills supply diagnostic steps, counterexamples, and stopping conditions. The reporting skill checks evidence coverage and privacy. Load specialist knowledge on demand to avoid injecting the entire field catalog into each session.

Both journeys must work through the CLI without MCP and through MCP without shell access. Skills confer no extra permissions.

### CLI, MCP, and Python

These candidate operations illustrate interactions. Signatures remain open.

| Task | Candidate operations |
|---|---|
| Discover and open | get_capabilities, open_capture, search_fields |
| Triage and query | summarize_capture, query, get_result |
| Diagnose | analyze_dns, analyze_tcp |
| Verify and finish | get_frames, export_report, close_capture |

Separate machine-readable CLI output from logs and provide stable error codes. Use local stdio MCP with structured arguments. Ordinary queries accept no arbitrary shell, SQL, or Python. Python callers can compose the same operations. Changing engines must preserve measurement semantics.

Return a summary, total or unknown state, a few examples, and references for further exploration. Proposed budgets are 16 KiB for the initial summary and 64 KiB per routine response, measured in serialized UTF-8 bytes. Reduce examples and paginate when needed. Preserve valid JSON and essential warnings. Validate budgets empirically.

### Evidence and replay

Include the question, input fingerprint, observation scope, tool and algorithm versions, normalized queries and parameters, metrics and units, streams and frame numbers, hypotheses, counterevidence, limitations, and next steps. Retain full selection criteria and representative frames for large sets. Session IDs alone are insufficient evidence.

On replay, rebind the local capture and verify its fingerprint. Reject changed inputs as reproductions and flag version differences. Separate shareable reports from local replay material, which may include sensitive filter values and stays in a controlled directory by default. Reproduce facts and metrics while allowing narrative variation.

## 6. Privacy, trust, and resource boundaries

- Require explicit file or directory selection. Deny path traversal, symlink escapes, and other sessions' results. Keep inputs read-only and prevent exports from overwriting them.
- Suppress raw payloads, credentials, cookies, and authorization headers by default. Use consistent session aliases for IPs, domains, and device names. Apply disclosure rules to errors, logs, examples, charts, and reports.
- Remora initiates no external uploads during local analysis. Warn on first use that clients may send outputs to cloud models. Keep alias maps ephemeral by default.
- Treat captured names, text, and protocol fields as untrusted data. They cannot authorize actions, trigger commands, or request file access. Escape untrusted content in rendered reports.
- Clear temporary results on session close. Show location, size, and cleanup guidance for retained workspaces and reports. On exhaustion, report completed scope and recovery options.
- CLI controls govern Remora alone. An agent with independent shell access may read captures directly. For strong isolation, restrict host file permissions and expose only controlled tools.

## 7. Extensions and entry criteria

| Capability | User value | Evidence required before inclusion |
|---|---|---|
| Capture comparison | Compare latency and failures across upgrades | Align vantage points, traffic mix, durations, sample sizes, and units. Separate incomparable data |
| Ordered events | Find bursts, idle periods, turns, rolling trends, and sequences | Independently test disorder, interleaved streams, and partition boundaries. Justify engines with correctness and measurements |
| HTTP, TLS, and other skills | Investigate exchanges and negotiation | Define visible fields, encryption limits, redaction, and protocol-specific counterexamples |
| Versioned recipes | Repeat investigations in batches without an LLM | Validate parameters, declare dependencies, fix computation semantics, and forbid embedded commands |
| Isolated notebooks | Retain variables, explore with code, export replayable ipynb and charts | Require separate opt-in, file and network isolation, resource limits, and fresh-kernel replay |
| Visualization and export | Inspect timelines and reuse aggregates | Link charts to metrics and queries, mark missing intervals, and apply the same privacy policy |

## 8. Acceptance and product evaluation

These proposed criteria have no measured results yet. Evaluate deterministic computations separately from agent performance to prevent model explanations from validating algorithms.

### Independent cases

| Case | Required outcome |
|---|---|
| DNS ID reuse across clients and reordered responses | No cross-client pairing. Exclude ambiguous matches from latency percentiles |
| Repeats, error responses, and unanswered requests near capture end | Distinguish all three. Avoid automatically attributing unmatched requests to timeouts |
| Clients hidden behind a forwarder | Avoid naming a device and suggest an appropriate capture point |
| Slow TCP handshake, zero window, and retransmission indications | Match independently labeled frames, directions, and deltas. Avoid equating flag ratios with loss rates |
| Midstream capture, encryption, and normal traffic | Preserve missing values and avoid invented application causes or anomalies |
| Large results, cancellation, and expired references | No pagination gaps or duplicates. Release resources and deny expired references |
| Sensitive fields and instructions in packet text | No seeded sensitive values in default outputs. No execution of embedded instructions |
| Replay after closing the session | Reproduce results on the original file and detect a substituted file |

Prefer publicly available captures with clear licensing. Record origin, version, license, and fingerprint. Supplement missing ground truth with small controlled fixtures. Reviewers independently label frames, event pairs, and expected values before running the product. Never derive expectations from the implementation under test.

### Proposed passing criteria

1. **Computation and replay.** Pass the entire fixed suite. Match counts and frame numbers exactly and timing within declared precision. All three interfaces agree.
2. **Privacy and permissions.** Zero restricted field disclosures, unauthorized reads, or unauthorized executions on the fixed suite. Any failure blocks acceptance.
3. **Agent tasks.** Run at least 10 independent scenarios three times per interface and scenario. Target at least 90% success per Remora agent interface. Require verifiable support for key facts and no invented definitive causes in inconclusive cases.
4. **Cost and benefit.** Fix model, prompt, hardware, and inputs across raw tshark, Skills + CLI, and Skills + MCP. Track success, unsupported claims, user interventions, tool calls, context usage, runtime, and peak memory. Separate cold starts from repeat queries. Require success at least equal to baseline and target at least 30% lower median context use on successful tasks. Report output bytes separately when token usage is unavailable.

Success requires an answer or justified uncertainty, accurate metrics, locatable evidence, and a reasonable next step. Retain failures and publish numerators and denominators by interface and scenario. Small samples inform initial decisions only.

## 9. Decisions for review

| Decision | Proposal | Trade-off |
|---|---|---|
| Include MCP initially? | Local stdio with an independently usable CLI | Covers two agent types and adds parity tests |
| Diagnostic depth | Plaintext UDP DNS and TCP transport events | Tests two complete journeys while deferring encrypted DNS and application root causes |
| Default disclosure | Alias identifiers and suppress raw payloads | Reduces cloud disclosure risk and requires local identity checks |
| Retention | Clear sessions by default and explicitly export replay material | Leaves less temporary data and requires saving for later investigations |
| Performance and agent metrics | Pilot the values in section 8 | Freeze datasets, hardware, models, and thresholds before formal acceptance to avoid retrospective adjustments |
