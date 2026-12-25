# ttllens


[![ci](https://github.com/xuange-hu/ttllens/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/ttllens/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/ttllens/releases/tag/v1)

data lifetime and retention policy verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd ttllens
python -m pip install "ttllens @ git+https://github.com/xuange-hu/ttllens@v1"
python -m ttllens --manifest config/example.json
python -m ttllens --manifest config/example.json --format json
python -m ttllens --manifest config/example.json --fail-on critical
```

第一条命令输出：

```text
ttllens report
  fields      : 3
  PII fields  : 2
  permanent   : 1
  findings    : 5
  [critical] TTL001 example.json:4 PII without TTL
             evidence: field=user_phone ttl_days=null
  [high    ] TTL003 example.json:4 no deletion path
             evidence: field=user_phone delete_path missing
  [high    ] TTL002 example.json:5 TTL beyond policy
             evidence: field=user_email ttl=365d max=90d
  [medium  ] TTL004 example.json:6 unmarked PII-looking field
             evidence: field=contact_address looks like PII but pii=false
  [low     ] TTL005 example.json:6 owner missing
             evidence: field=contact_address owner missing
  note: name-based PII detection is a triage signal; confirm with your data classification
```

## 设计要点

- A PII field with ttl_days=null is counted as permanent retention.
- Name heuristics catch unmarked PII without relying on annotations alone.
- Owner is a first-class field: retention without accountability is a finding.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
