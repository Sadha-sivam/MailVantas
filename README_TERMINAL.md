# MailVantas Step 0 + Step 1 terminal patch bundle

This bundle targets the `MailVantas_v3.zip` source tree. It is designed for you to run directly in Kali Linux; it does not require another AI or code editor.

## 1. Stop the running app and back up your project

```bash
cd ~/Mailvantas_v3/mailvantas_work
tar --exclude="node_modules" --exclude=".next" --exclude=".venv" --exclude="__pycache__" -czf "../mailvantas_work_before_step0_1_$(date +%Y%m%d_%H%M%S).tar.gz" .
```

Do not delete `.env` or the SQLite database.

## 2. Extract this ZIP into the project root

```bash
unzip -o ~/Downloads/mailvantas_patches_step0_1.zip -d .
```

## 3. Apply Step 0: persist verdict details

```bash
python3 scripts/patches/step0_verdict_detail.py
```

This persists the verdict engine's existing `coverage`, `inconclusive_reasons`, `recommended_action`, `recommended_action_reason`, `user_summary`, and `skipped_checks` in `verdict_detail`. It does not change verdict calculations or verdict labels.

## 4. Backfill old incidents (dry-run first)

```bash
.venv/bin/python scripts/backfill_verdict_detail.py tenant-dev
```

Review the output. Only records with retained investigation state that recomputes to the exact same stored verdict are eligible. Missing-state and mismatched records are skipped.

If the dry-run counts look reasonable, apply:

```bash
.venv/bin/python scripts/backfill_verdict_detail.py tenant-dev --apply
```

A SQLite backup is created before writing. The script never changes the stored verdict.

## 5. Apply Step 1: compact selected-email bar

```bash
python3 scripts/patches/step1_layout.py
```

The selected-email bar is limited to Inbox (`triage`), Timeline (`stream`), Graph, and Exposure (`surface`). Home, Sender Intelligence, and Governance no longer show it. The bar has Change email and Open full analysis actions, with IDs and counts under Technical details. It displays the actual retained thread ID when present.

## 6. Run checks

From the project root:

```bash
.venv/bin/python -m pytest tests/test_inconclusive_verdict.py tests/test_verdict_engine_unit.py tests/test_verdict_detail_contract.py -q
```

Frontend type check:

```bash
cd apps/web
npm run typecheck
```

If there is no `typecheck` script, use:

```bash
npx tsc --noEmit
```

Then restart from the project root:

```bash
cd ../..
MAILVANTAS_DEMO_MODE=true ./scripts/start-local.sh
```

## Safety and limits

- Scripts are idempotent and validate expected source anchors before writing.
- Original source files are backed up under `.patch_backups/`.
- Backfill is dry-run by default and requires `--apply` to write.
- Backfill does not change verdicts; it skips cases where current recomputation disagrees with the stored verdict.
- If any script prints `[FAIL]`, stop and send the complete terminal output. Do not manually edit around it.
- Never paste `.env`, OAuth credentials, encryption keys, access tokens, or raw email contents into chat.
- This bundle exposes existing reasons; it does not yet redesign the 80% coverage policy. That requires separate rule changes and tests based on the real reason breakdown.
