# RCA agent への委譲を検証する

1 回の実行で 1 件の RCA 依頼を再現します。Kubernetes ServiceAccount の JWT を標準入力から読み、ZeroID の `client_credentials` で依頼元を認証します。委譲元トークンの宛先は両 MCP、スコープは `kubernetes:read grafana:read` です。

RCA agent の検証用鍵で交換ごとに署名し、同じ委譲元トークンから `token_exchange` で次の 2 件を発行します。

- Kubernetes MCP 宛ての `kubernetes:read`
- Grafana MCP 宛ての `grafana:read`

ZeroID の JWKS で署名を検証し、発行者、期限、宛先、スコープ、依頼元 (`sub`)、実行者 (`act.sub`)、委譲系統 (`mission_id`) を確認します。両方が成功したときだけ、依頼元・実行者・宛先・スコープ・有効期限を JSON 配列で表示します。トークンはプロセス内で扱い、既定では発行と検証だけで終了します。

### ローカルで再現する

統合テストには Go 1.27、Docker、Linux を使用します。TypeScript 版には Node.js 22 以上と npm も必要です。隣に ZeroID をチェックアウトし、zeroidctl のルートで実行します。

```sh
git clone https://github.com/keisuk-t/zeroid.git ../zeroid
git -C ../zeroid checkout daae2f874ba7f04b6bacd6fd8f345964dced5494
cd rca
go -C go test ./...
./integration.sh ../../zeroid go

npm --prefix typescript ci
npm --prefix typescript test
./integration.sh ../../zeroid typescript
```

TypeScript 版は [ZeroID SDK](https://www.npmjs.com/package/@highflame/sdk) の `issueFederated`、`buildActorAssertion`、`delegate`、`verify` を使います。SDK 1.2.0 の型定義は `resource` を単一文字列としていますが、実装は配列も送信できるため、親トークンに限り 2 宛先を配列で指定しています。SDK の更新時は両宛先の発行を統合テストで確認してください。

統合テストは Go の overlay で ZeroID のテストヘルパーを読み込みます。検証したコミットを上記に示しています。ZeroID サーバーと PostgreSQL を起動し、ZeroID 付属の模擬 Kubernetes 発行者を登録します。実クラスタや Grafana の資格情報は不要です。

`team-a` と `team-b` の同名 ServiceAccount `requester` を別の ZeroID identity に紐づけ、共通の RCA agent に並行して委譲します。各 namespace の出力と、同じ ServiceAccount JWT で再認証したときの HTTP 401 を確認します。

### 構成済みの ZeroID で試す

- 同一 account / project 内に依頼元と RCA agent を登録します。依頼元は workload issuer の発行者と `system:serviceaccount:<namespace>:<name>` を使って紐づけます。
- 依頼元に `client_credentials`、RCA agent に `token_exchange` を許可します。双方のポリシーで上記 2 スコープと両 MCP のリソース URI を許可します。統合テストでは最大 TTL を 600 秒、委譲の深さを 1 に設定します。
- RCA agent に P-256 公開鍵を登録します。対応する PKCS#8 PEM 秘密鍵を読み取り専用で用意します。環境変数には鍵のパスを指定します。

```sh
go -C go build -o /tmp/zeroidctl .
kubectl -n team-a create token requester --audience="$ZEROID_ISSUER" --duration=10m |
  /tmp/zeroidctl -issuer "$ZEROID_ISSUER" -actor "$RCA_WIMSE_URI" \
    -actor-key "$RCA_KEY_PATH" \
    -kubernetes https://k8s.example/mcp -grafana https://grafana.example/mcp
```

上の例は `rca` ディレクトリで実行します。TypeScript 版は `npm --prefix typescript ci` と `npm --prefix typescript run build` の後、パイプの右側の `/tmp/zeroidctl` を `node typescript/dist/main.js` に置き換えます。引数・設定・出力形式は共通です。

ZeroID の接続先が issuer と異なる場合は `-server` で指定します。HTTP はループバック IP だけに許可します。途中で失敗した場合も発行済みのトークンは期限まで有効な場合があります。再実行時には新しい ServiceAccount JWT を使います。

### 既存 MCP で読み取りを確認する

上記のコマンドに `-probe routes.json` を追加すると、1 回の実行で受け付けた依頼にランダムな ID を割り当てます。プロセス内の受付記録はその ID、検証済みの親トークン（`mission_id` を含む）、依頼元に対応する設定を保持します。各 MCP 呼び出しの直前に、依頼 ID、期限、委譲系統、依頼元、実行者、宛先、スコープを照合します。

設定は管理者が用意します。接続先、鍵、設定ファイルや起動引数をエージェントに変更させず、API 用の資格情報はこの CLI だけにマウントしてください。以下は設定例です。

```json
{
  "server": "https://zeroid.example",
  "issuer": "https://zeroid.example",
  "actor": "spiffe://zeroid.example/account/project/agent/rca-agent",
  "kubernetes": "https://k8s.example/mcp",
  "grafana": "https://grafana.example/mcp",
  "bindings": [
    {
      "requester": "spiffe://zeroid.example/account/project/agent/team-a",
      "clientId": "https://cluster.example#system:serviceaccount:team-a:requester",
      "namespace": "team-a",
      "orgId": 2,
      "kubernetesTokenFile": "/run/rca/team-a/kubernetes",
      "grafanaTokenFile": "/run/rca/team-a/grafana"
    }
  ]
}
```

- `server` は ZeroID 接続先（末尾スラッシュなし）、`issuer` はトークンの発行者です。両 MCP の URI は実際の Streamable HTTP 接続先と一致させます。
- `requester` は親の `sub`、`clientId` は親の `client_id` です。両方に一致する行が 1 件あり、ServiceAccount の namespace が一致する場合だけ処理します。
- Kubernetes API 宛ての短命な ServiceAccount トークンを Bearer として渡し、固定の namespace で `pods_list_in_namespace` を `limit=1` で実行します。ZeroID 宛ての JWT は標準入力で別途渡します。
- Grafana の対象組織に所属する参照用 ServiceAccount のトークンと `orgId` をそれぞれ `X-Grafana-Service-Account-Token` と `X-Grafana-Org-Id` に設定し、`search_folders` を実行します。

API 用トークンは各ファイルに 1 個ずつ用意してください。更新は呼び出し側で行います。成功時は出力に `probe`（依頼 ID、ツール名、namespace または組織 ID）が加わります。ツールの応答本文は破棄します。受付記録は終了時に消えるため、複数プロセスにまたがる依頼管理には別途永続化が必要です。

### 両 MCP を使う統合テスト

ローカルの専用環境で次の構成を用意します。依頼元の認証には引き続き ZeroID の模擬発行者を使用します。

- kubernetes-mcp-server v0.2.0 を `127.0.0.1:18081` で起動します。検証時の TOML は以下の通りです。接続先と CA のみを含む kubeconfig を使い、API サーバーが各 Bearer を検証します。
- mcp-grafana v2.10.0 は `GRAFANA_URL` に Grafana を指定し、`--address 127.0.0.1:18082 --transport streamable-http --disable-write --require-user-credentials --enabled-tools search` で起動します。組織の動的切り替えは無効にします。

```toml
port = "18081"
bind_address = "127.0.0.1"
kubeconfig = "/path/to/cluster-only.kubeconfig"
require_oauth = true
cluster_auth_mode = "passthrough"
skip_jwt_verification = true
read_only = true
enabled_tools = ["pods_list_in_namespace"]
```

`team-a` と `team-b` にそれぞれ Pod 一覧の読み取りを許可した ServiceAccount を用意し、Grafana の組織 ID 2 と 3 にそれぞれ Viewer を用意します。専用ディレクトリに `team-a.k8s`、`team-a.grafana`、`team-b.k8s`、`team-b.grafana` として対応するテスト用トークンをマウントします。

```sh
ZEROIDCTL_PROBE_DIR=/run/rca-test ./integration.sh ../../zeroid go
ZEROIDCTL_PROBE_DIR=/run/rca-test ./integration.sh ../../zeroid typescript
```

テストは両依頼を並行実行し、各依頼で両ツールが成功し、出力の依頼 ID と対象が一致することを確認します。依頼の混同や委譲先の取り違えは `go -C go test ./...` と `npm --prefix typescript test` で検証します。
