# zeroidctl

ZeroID の仕組みを理解するためのコマンドラインツール集です。ツールごとにディレクトリを分けています。

- [RCA agent への権限委譲](rca/) — Kubernetes ServiceAccount で依頼元を認証し、Kubernetes・Grafana MCP ごとの委譲トークンを検証します。[Go 版](rca/go/) と [TypeScript 版](rca/typescript/) で同じ操作を試せます。
