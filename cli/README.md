# zeroid 管理 CLI

ZeroID 管理 API を操作する Go 製コマンドラインツールです。zeroid クライアント (rca 等) が動く前に必要な設定 (ポリシー・identity・issuer 信頼・binding・OAuth client・API key) と、各種状態の参照 (委譲チェーン・監査ログ・有効期限) を扱います。クライアントが実行時に行うトークン発行・交換はこのツールの範囲外です。

```sh
go -C go build -o /tmp/zeroidctl .
```

## 接続設定

テナントは `X-Account-ID` / `X-Project-ID` / `X-User-ID` ヘッダで指定します。zeroid の管理 API には組み込み認証がなく、deployer の middleware やネットワーク層で保護されます。deployer 側の認証に必要なヘッダは `-H 'Name: value'` (繰り返し可) で渡してください。

設定は flag > 環境変数 > プロファイルの順で解決します。
`config set --header` で保存したヘッダは、プロファイルのサーバー URL と接続先が一致する場合だけ送信します（末尾のスラッシュは無視）。`config set` で URL を変更すると保存済みヘッダを削除するため、新しい接続先のヘッダを改めて指定してください。

```sh
# プロファイル (~/.config/zeroidctl/config.json、0600)
zeroidctl config set prod --server https://zeroid.example --account acct-1 --project proj-1 --user admin@example.com
zeroidctl config use prod
zeroidctl config list

# または環境変数
export ZEROID_SERVER=https://zeroid.example
export ZEROID_ACCOUNT_ID=acct-1
export ZEROID_PROJECT_ID=proj-1
```

サーバー URL は HTTPS のみです (loopback では HTTP を許可)。出力は既定でテーブル、`-o json` で生の応答 JSON です。

## コマンド

### 設定 (write)

- `policy create|update|delete` — credential policy。grant type、scope、resource URI、最大 TTL、委譲の深さを許可範囲として定義します。
- `identity create|update|delete|expire` — identity の登録と属性・公開鍵 (`--public-key-file` に PEM)・ステータス更新。`delete` は下位の identity ごと soft delete するため、運用では `expire` / `agent deactivate` を優先してください。
- `identity adopt|dismiss|offboard` — discovered identity の採用 (owner 必須)・却下、人の退職処理。
- `issuer create|update|delete|refresh` — 外部発行者の信頼。`--kind person|workload`、`--preset entra|okta|gcp`、audiences、claim mapping/constraints、first_contact を設定します。`--disabled` で作成し、ownership を確認してから `issuer update <id> --enabled` で有効化できます。
- `binding create|update|delete` — issuer 配下で credential の subject (`system:serviceaccount:ns:name` 等) と identity を紐づけます。`--with-client` で identity の登録鍵を使う `private_key_jwt` の OAuth client を同時に作成します。
- `agent register|update|activate|deactivate|rotate-key|delete` — identity と API key を一括登録する簡易経路。`api_key` は応答に一度だけ表示されます。
- `apikey create|revoke`、`client create|delete|rotate-secret`、`credential revoke|rotate`、`user revoke <subject>`。

create/update の body は flag で指定するほか、`-d @file.json` または `-d '{...}'` で JSON 全体を渡せます。明示した flag が body の同名キーを上書きし、update (PATCH) では指定した flag のみ送信されます。

### 参照 (read)

- 上記リソースの `list` / `get` (policy, identity, issuer, binding, agent, apikey, client, credential)
- `identity by-wimse <uri>`、`identity schema`、`identity list --status discovered`
- `issuer check --issuer URL --kind workload` — trust 前の discovery/JWKS 疎通確認
- `issuer discovery <id>`、`issuer verify-id-token`、`issuer verify-workload-token` — ownership proof
- `delegation chains|graph|by-jti` — 委譲ツリー (mission_id) ごとの経路と scope 減衰
- `audit` — identity-audit-logs (`--identity-id` `--table` `--action` `--user-id`)
- `expiring [--within 7d]` — 期限切れが近い identity / policy / API key
- `status` — `/health` `/ready` `/.well-known/jwks.json` (テナント不要)
- `api <METHOD> <path> [-d body] [-q k=v]` — 未対応リソース (attestation、tenant-settings、cimd、signals、observed-resources 等) の汎用呼び出し

## RCA シナリオの設定例

[rca/](../rca/) の「構成済みの ZeroID で試す」に対応する手順です。

```sh
# 委譲元 (client_credentials) と RCA agent (token_exchange) 用ポリシー
zeroidctl policy create --name rca-requester -o json \
  --allowed-grant-types client_credentials \
  --allowed-scopes kubernetes:read,grafana:read \
  --allowed-resources https://k8s.example/mcp,https://grafana.example/mcp \
  --max-ttl 600 --max-delegation-depth 1
zeroidctl policy create --name rca-agent -o json \
  --allowed-grant-types urn:ietf:params:oauth:grant-type:token-exchange \
  --allowed-scopes kubernetes:read,grafana:read \
  --allowed-resources https://k8s.example/mcp,https://grafana.example/mcp \
  --max-ttl 600 --max-delegation-depth 1

# クラスタの workload issuer を信頼 (audience は zeroid の issuer)
zeroidctl issuer create --kind workload --display-name "RCA cluster" -o json \
  --issuer https://k8s-issuer.example --audiences "$ZEROID_ISSUER"

# 依頼元 identity を登録し ServiceAccount の subject と紐づける
zeroidctl identity create -o json --external-id team-a --type agent \
  --owner-user-id user-admin --policy <requester-policy-id>
zeroidctl binding create --issuer-id <issuer-id> \
  --subject-key system:serviceaccount:team-a:requester --identity-id <identity-id>

# RCA agent identity に P-256 公開鍵を登録
zeroidctl identity create -o json --external-id rca-agent --type agent \
  --owner-user-id user-admin --policy <agent-policy-id> --public-key-file rca-agent.pub
```

発行者・binding・delegation の確認は `issuer list` `binding list --issuer-id <id>` `delegation chains` で行えます。

## 統合テスト

rca と同じ overlay 方式で、zeroid リポジトリのテスト基盤 (PostgreSQL + mockidp) を使います。

```sh
./integration.sh ../../zeroid
```

`cli/testdata/cli_test.go` が zeroid の `tests/integration` に差し込まれ、policy→identity→issuer→binding の作成から各種参照までを実サーバー相手に検証します。
