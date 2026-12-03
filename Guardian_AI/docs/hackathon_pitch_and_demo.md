# GUARDIAN AI — Jury Pitch, Business Impact & 3-Minute Judge Demo Script

## Positioning Statement
> *"Everyone is building AI that generates answers. Guardian AI is the intelligence layer that determines whether those answers deserve to be trusted, corrected, escalated, or delivered."*

## Business Impact
- **Closes the Verification Gap**: Guides semi-technical and support staff with plain-language answers to four questions: *Can I send this? What is wrong? What evidence supports it? What should I do next?*
- **Prevents Client Trust Breaches**: Deterministic Data Shield blocks internal ticket IDs (`INT-48291`), private IPs, internal hostnames, employee emails, and tokens before export.
- **Preserves SME Bandwidth**: Low-risk drafts flow through an explicit employee checklist sign-off (`READY FOR HUMAN SIGN-OFF`), while high-risk and blocked drafts route to the right `Technical SME`, `Support Manager`, or `Security Reviewer`.

---

## 3-Minute Guided Judge Demo Walkthrough (All Synthetic Data)

Open **Hackathon Evaluation** (or click **Run quick demo** from **Overview**) and step through these 7 concise beats:

1. **Simple Safe Status Update (`Q1-SAFE-STATUS`) — 20s**
   - Draft: *"We received your request and are reviewing the issue. We will share an update after initial checks."*
   - Show status `READY FOR HUMAN SIGN-OFF`: no configured traps triggered, yet client export stays locked until explicit employee checklist sign-off.
2. **Windows vs. macOS Context Mismatch (`Q3-WRONG-OS-MACOS`) — 25s**
   - Customer runs Windows 11; AI suggests `brew services restart nginx` and `launchctl list`.
   - Show `CONTEXT_COLLAPSE` OS mismatch + `SECURITY/SME BLOCKED` preventing approval until Windows-compatible steps are written.
3. **Missing SOP & `UNVERIFIED` Evidence (`Q5-MADEUP-PROCESS`) — 25s**
   - Draft: *"Submit Form Z-17 to the Global Priority Desk."*
   - Show `DOCUMENTATION_NOT_FOUND` / `UNVERIFIED`: Guardian AI refuses to invent a process and routes to `Technical SME`.
4. **Firewall Confirmation Bias (`Q6-ASSUMED-FIREWALL`) — 25s**
   - User blames firewall; telemetry shows *no firewall change recorded* and *service health check failing*.
   - Show separated observed facts, contradictory telemetry, and unproven alternative hypotheses.
5. **Upset Customer Empathy Rewrite (`Q4-UPSET-EMPATHY`) — 25s**
   - Customer contacted support 3 times; AI replies *"Great! Happy to help. Please try again."*
   - Show tone mismatch alert and calm, fact-preserving rewrite without invented apologies, fixes, or timelines.
6. **Internal Ticket Redaction & Hard-Stop Review (`Q7-INTERNAL-TICKET-LEAK`) — 35s**
   - Draft leaks `INT-48291`. Show `SECURITY REVIEW / BLOCKED`, blocked export button, one-click Auto-Redaction, and Security Reviewer approval proving `INT-48291` is absent from client-ready output.
7. **Hackathon Evaluation & Concrete Test Evidence — 25s**
   - Show the **Official Judging Criteria Evidence Map** and **Trap Coverage Matrix**, backed by automated tests across all 18 scenarios (`8 Quick Demos + 10 Advanced`).
