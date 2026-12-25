---
harness: omp
probe: omp
command: omp
---
oh-my-pi coding agent, interactive. No approval prompts by default.

## Model selection

If the user just requests omp, ask once per orchestration task:
"Which omp setup should I use?"

1. **Current configuration** - use the saved model and thinking settings.
2. **Presets** - show the numbered model IDs and efforts below and ask
   which to use.
3. **Browse models** - list distinct chat providers from `omp models --json`
   on the target machine. Ask for a provider, then show its models with
   `omp models <provider>`. Ask for a model, then a supported thinking level.
   Use the sole level if there is only one. Omit `--thinking` if none are listed.

Skip questions the user already answered. For a named model, clarify ambiguous
provider matches, use a matching preset's effort or follow the browse steps
for missing details. Honor explicit effort overrides. Reuse the selection
for subsequent omp launches in this task unless the user specifies otherwise.

For current configuration, use the `omp-<role>` template. For a model override,
check the ID and effort on the target machine, then follow the direct-launch
procedure in SKILL.md section 3 with the selected flags. Send the same role
instructions and task. Leave templates and saved settings unchanged.

## Presets

- One-off model/thinking overrides: pass `--model <provider/slug>` and
  `--thinking <level>` (`off|minimal|low|medium|high|xhigh|max|persistent|auto`).
  Check exact model IDs and supported levels with `omp models [provider]`.
  Example presets (verified 2026-12, omp 19.8.6):
  1. `omp --model coralbricks-subscription/deepseek-v4.1-flash-value --thinking max`
  2. `omp --model minimax-code/DeepSeek-Flash --thinking max`
  3. `omp --model opencode-go/deepseek-v4.1-flash --thinking max`
  4. `omp --model coralbricks-subscription/amazon-ergo-1.0-value --thinking high`
  5. `omp --model zai/glm-5.4 --thinking max`
  6. `omp --model minimax-code/MiniMax-M4 --thinking max`
  7. `omp --model kimi-code-global/k3.1-pro --thinking max`
  8. `omp --model kimi-code-global/k3.2-flash --thinking high`
  9. `omp --model coralbricks-subscription/deepseek-v4.1-flash-abliterated-value --thinking max`

  [Ergo](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0-coding-tools.html)
  uses fixed effort. omp lists only `high` for this CoralBricks model.
  `max` matches the published API defaults for
  [GLM-5.4](https://docs.z.ai/api-reference/llm/chat-completion),
  [MiniMax-M4](https://platform.minimax.io/docs/api-reference/text-openai-api)
  and [Kimi K3.1 Pro](https://huggingface.co/moonshotai/Kimi-K3.1-Pro).

## Launch notes

- No first-run trust prompt seen; the non-blocking "Update Available"
  startup banner did not interfere with `hc send` (tested 2026-12, Windows).
- On Windows the npm package installs an `omp` shell shim, which is what the
  template's `sh` finds. For a direct launch without a template, invoke via
  `sh -c 'omp ...'` or `omp.cmd`.
