# zeroidctl

ZeroID の仕組みを理解するためのコマンドラインツール集です。ツールごとにディレクトリを分けています。

- [管理 CLI](cli/) — ZeroID 管理 API の設定 (ポリシー・identity・issuer 信頼・binding・OAuth client・API key) と状態参照 (委譲チェーン・監査・有効期限) を行う Go 製ツールです。
- [RCA agent への権限委譲](rca/) — Kubernetes ServiceAccount で依頼元を認証し、Kubernetes・Grafana MCP ごとの委譲トークンを検証します。[Go 版](rca/go/) と [TypeScript 版](rca/typescript/) で同じ操作を試せます。
- [MCP gateway](gateway/) — ZeroID の on-behalf 交換でエージェントから MCP サーバへのアクセスを仲介します。
