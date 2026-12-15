# `joinlint`

Zero-float (`*big.Rat`), zero-dependency MIT-licensed Go library, CLI, virtual-clock timeline simulator, GitHub Action, and MCP server for **[`joinhook.dev`](https://joinhook.dev)** cross-protocol webhook correlation barriers.

## Highlights

- **Declarative Barrier Specs (YAML, JSON, JSONC):** Define named document slots (`po`, `asn`, `invoice`, `ack_997`), correlation key normalization pipelines (`trim`, `upper`, `strip_prefix`, `strip_leading_zeros`, `regex_extract`), split-shipment `cardinality: many` readiness guards (`ready_when`), SLA timers (`sla_after`), and `all_required` or boolean quorum rules.
- **Zero `float64` Anywhere:** Enforced by `nofloat_test.go`. All cross-slot currency tolerances (`abs(dec_sub($.invoice.grand_total, $.po.total_amount)) <= "0.05"`) and split-shipment quantity sums run on exact `*big.Rat` rationals.
- **Virtual-Clock Timeline Simulator (`sim`):** Test 72-hour missing-ASN alerts, change orders, split shipments, and invoice variance discrepancies offline in milliseconds in CI before deploying.

## Quickstart

```sh
# Validate a barrier specification
joinlint validate examples/procure-to-pay-3way.yaml

# Verify cross-protocol correlation keys collapse identically
joinlint key-test --expect-equal examples/procure-to-pay-3way.yaml "PO-004821" "004821" "po-4821"

# Run an offline virtual-clock timeline simulation
joinlint sim examples/procure-to-pay-suite.yaml

# Start stdio MCP server for coding agents
joinlint mcp
```

## License

MIT
