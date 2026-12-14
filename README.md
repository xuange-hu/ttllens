# ttllens

data lifetime and retention policy verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd ttllens
python -m pip install -e .
python -m ttllens --manifest config/example.json
python -m ttllens --manifest config/example.json --format json
python -m ttllens --manifest config/example.json --fail-on critical
```

## 设计要点

- A PII field with ttl_days=null is counted as permanent retention.
- Name heuristics catch unmarked PII without relying on annotations alone.
- Owner is a first-class field: retention without accountability is a finding.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
