# Engineering decisions — v3 work session

- The exact uploaded repository archive `MailVantas_v2(2).zip` is the only source tree modified. Its internal `CHANGES.md` describes it as a recovery snapshot rebuilt from `MailVantas_clean.zip`; that provenance note is preserved as a source fact, not silently rewritten.
- The master engineering prompt is included at `docs/MASTER_ENGINEERING_PROMPT.md`. The 16 screenshots named by the prompt were not attached. UI decisions were based on the written requirements and existing source only.
- URL grouping uses `libpsl` through the system library where present; a conservative fallback covers common multi-label suffixes. No network request is made to update a suffix list at runtime.
- External URL/domain intelligence remains opt-in. A privacy-blocked lookup is not interpreted as a clean reputation answer.
- The verdict engine now requires at least 80% recorded coverage for a low-risk BENIGN result. Missing checks produce INCONCLUSIVE with reason codes; this intentionally changes tests that previously treated an empty completed state as BENIGN.
- Engine quality metrics with no meaningful denominator are null and excluded from the weighted mean. Letter grades and the fabricated 90% provenance default are removed; the endpoint aggregates a bounded tenant-wide incident window.
- The graph API aggregates links to at most 12 domain nodes by default and labels relationships as recorded evidence, not proof of user clicks or compromise.
- The frontend dependency install could not complete due to registry/network timeout. Frontend build, lint, typecheck and browser tests therefore remain unverified.
