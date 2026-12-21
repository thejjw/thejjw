---
harness: omp
probe: omp
command: omp
---
oh-my-pi coding agent, interactive. No approval prompts by default.

- One-off model/thinking overrides: pass `--model <provider/slug>` and
  `--thinking <level>` (`off|minimal|low|medium|high|xhigh|max|persistent|auto`).
  Check exact model IDs and supported levels with `omp models [provider]`.
  Example presets (verified 2026-12, omp 19.8.6):
  - `omp --model coralbricks-subscription/deepseek-v4.1-flash-value --thinking max`
  - `omp --model minimax-code/DeepSeek-Flash --thinking max`
  - `omp --model opencode-go/deepseek-v4.1-flash --thinking max`
  - `omp --model coralbricks-subscription/amazon-ergo-1.0-value --thinking high`
  - `omp --model zai/glm-5.4 --thinking max`
  - `omp --model minimax-code/MiniMax-M4 --thinking max`
  - `omp --model kimi-code-global/k3.1-pro --thinking max`

  [Ergo](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0-coding-tools.html)
  uses fixed effort. omp lists only `high` for this CoralBricks model.
  `max` matches the published API defaults for
  [GLM-5.4](https://docs.z.ai/api-reference/llm/chat-completion),
  [MiniMax-M4](https://platform.minimax.io/docs/api-reference/text-openai-api)
  and [Kimi K3.1 Pro](https://huggingface.co/moonshotai/Kimi-K3.1-Pro).
- No first-run trust prompt seen; the non-blocking "Update Available"
  startup banner did not interfere with `hc send` (tested 2026-12, Windows).
- On Windows the npm package installs an `omp` shell shim, which is what the
  template's `sh` finds. For a direct launch without a template, invoke via
  `sh -c 'omp ...'` or `omp.cmd`.
