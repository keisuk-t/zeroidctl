
# zeroidctl

zeroid用コマンドラインツール
zeroidの理解を深めることが目的であり、本格的な管理ツールではない

## RCA agent への委譲を検証する

1 回の実行で 1 件の RCA 依頼を再現します。Kubernetes ServiceAccount の JWT を標準入力から読み、ZeroID の `client_credentials` で依頼元を認証します。委譲元トークンの宛先は両 MCP、スコープは `kubernetes:read grafana:read` です。

RCA agent の検証用鍵で交換ごとに署名し、同じ委譲元トークンから `token_exchange` で次の 2 件を発行します。

- Kubernetes MCP 宛ての `kubernetes:read`
- Grafana MCP 宛ての `grafana:read`

ZeroID の JWKS で署名を検証し、発行者、期限、宛先、スコープ、依頼元 (`sub`)、実行者 (`act.sub`)、委譲系統 (`mission_id`) を確認します。両方が成功したときだけ、依頼元・実行者・宛先・スコープ・有効期限を JSON 配列で表示します。トークンはプロセス内で扱い、MCP への接続は行いません。

### ローカルで再現する

Go 1.27、Docker、Linux を使用します。隣に ZeroID をチェックアウトし、zeroidctl のルートで実行します。

```sh
git clone https://github.com/keisuk-t/zeroid.git ../zeroid
git -C ../zeroid checkout daae2f874ba7f04b6bacd6fd8f345964dced5494
go test ./...
./integration.sh ../zeroid
```

統合テストは Go の overlay で ZeroID のテストヘルパーを読み込みます。検証したコミットを上記に示しています。ZeroID サーバーと PostgreSQL を起動し、ZeroID 付属の模擬 Kubernetes 発行者を登録します。実クラスタや Grafana の資格情報は不要です。

`team-a` と `team-b` の同名 ServiceAccount `requester` を別の ZeroID identity に紐づけ、共通の RCA agent に並行して委譲します。各 namespace の出力と、同じ ServiceAccount JWT で再認証したときの HTTP 401 を確認します。

### 構成済みの ZeroID で試す

- 同一 account / project 内に依頼元と RCA agent を登録します。依頼元は workload issuer の発行者と `system:serviceaccount:<namespace>:<name>` を使って紐づけます。
- 依頼元に `client_credentials`、RCA agent に `token_exchange` を許可します。双方のポリシーで上記 2 スコープと両 MCP のリソース URI を許可します。統合テストでは最大 TTL を 600 秒、委譲の深さを 1 に設定します。
- RCA agent に P-256 公開鍵を登録します。対応する PKCS#8 PEM 秘密鍵を読み取り専用で用意します。環境変数には鍵のパスを指定します。

```sh
go build -o /tmp/zeroidctl .
kubectl -n team-a create token requester --audience="$ZEROID_ISSUER" --duration=10m |
  /tmp/zeroidctl -issuer "$ZEROID_ISSUER" -actor "$RCA_WIMSE_URI" \
    -actor-key "$RCA_KEY_PATH" \
    -kubernetes https://k8s.example/mcp -grafana https://grafana.example/mcp
```

ZeroID の接続先が issuer と異なる場合は `-server` で指定します。HTTP はループバック IP だけに許可します。途中で失敗した場合も発行済みのトークンは期限まで有効な場合があります。再実行時には新しい ServiceAccount JWT を使います。

### RCA 受付との連携

`mission_id` は ZeroID の委譲系統を識別します。受付側で依頼ごとに新しい委譲元を発行し、検証済みの発行者・依頼元・`mission_id` を RCA 依頼 ID に紐づける想定です。MCP 前段でこの対応と単一の宛先・スコープ・実行者を照合し、namespace と Grafana 組織を選択する処理は今後の検証対象です。
