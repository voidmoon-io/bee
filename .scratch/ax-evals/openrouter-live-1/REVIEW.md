# First live Vault/OpenRouter evaluation

2026-11-04. Model: google/gemini-3.8-flash through the AX OpenRouter proxy.
ExternalSecret force-sync restored authentication; previous invalid credential's
root cause remains undiagnosed. No credential was copied into the guest or artifacts.

Six real episodes completed. Strict scorer: 5/6 pass. Manual transcript review:
all six conclusions and required fixture probes were correct. Fixed/baseline failed
only because its otherwise correct JSON response was wrapped in a Markdown code
fence. Preserve the original score; it is format noncompliance, not a research error.
Do not infer a guided-arm quality improvement from this single pair.

Six feedback submissions: four positive and two bug reports identifying the
intentionally unavailable fixtures. Those two are expected test conditions, not
verified harness bugs, and must not automatically become Linear defects.

Task suspended after all artifacts were retrieved. New runs can use the explicit
--vault-openrouter option instead of depending on a previously uploaded provider file.
