# MCP gateway

エージェントは gateway 用の ZeroID access token を Bearer で送ります。gateway はリクエストごとに署名、issuer、有効期限、`resource` を検証し、許可された MCP サーバ 1 件向けに on-behalf 交換します。認可には `aud` を使いません。Kubernetes とファイルの経路も交換を必須とし、失効した親トークンを拒否します。

## 起動

Go 1.27 で [設定例](gateway.example.yaml) を環境に合わせて編集します。JSON も同じキーで指定できます。外部公開時は TLS を手前で終端します。

```sh
go run . -config gateway.example.yaml -listen 127.0.0.1:8080
curl https://gateway.example.com/mcp/metrics \
  -H "Authorization: Bearer $ZEROID_TOKEN" \
  -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agent","version":"1"}}}'
```

- `GET`、`POST`、`DELETE` の `/mcp/{route}` を設定済み URI に転送します。Origin がある場合は gateway の resource と同一オリジンのみ許可します。クエリは破棄し、MCP セッション・プロトコル・SSE 再開ヘッダを引き継ぎます。下流でもセッションと認証主体の対応を検証してください。
- `accountId`、`projectId`、`requester` (sub)、`clientId` は受信クレームと完全一致が必須です。`resolvedUserId` は交換時に ZeroID が解決したユーザーで絞り込みます。省略するとユーザーを問わず許可します。該当行が 1 件の場合のみ転送します。
- `zeroid` は交換後の JWT、`file` は毎回読み直したファイルの内容、`kubernetes` は TokenRequest で取得した 600 秒の SA token を Bearer にします。[RBAC 例](rbac.yaml) では専用 SA platform/gateway に team-a/reader の TokenRequest 作成だけを付与します。reader 自身の権限は必要な操作に絞り、audience はクラスタの API audience に合わせます。
- 401 は認証失敗・失効、403 は resource 不一致・許可行なし・複数一致、502 は交換や下流接続などの失敗です。下流の HTTP ステータスはそのまま返します。標準エラーの JSON 監査ログには受信側の sub、client_id、交換の親 JTI、下流 URI、mission_id、act チェーンを記録します。

ファイル経路は Authorization Bearer を受け付ける MCP サーバ向けです。RCA の mcp-grafana の起動例は専用ヘッダ X-Grafana-Service-Account-Token を要求するため、この経路の対象外です。

## ZeroID

zeroid.yaml の設定例です。gateway の resource は served_resources に登録します。下流には Bearer access token を使うため、第三者向け assertion が発行される exchange_only_resources から下流 URI を除外します。

```yaml
reserved_client_ids:
  names: [svc-gateway]
service_tokens:
  account_id: platform
  project_id: services
  served_resources:
    svc-gateway: ["https://gateway.example.com/mcp"]
  # workload_token 使用時
  workload_issuer:
    issuer: https://cluster.example.com
    jwks_uri: https://cluster.example.com/openid/v1/jwks
  workload_clients:
    svc-gateway: system:serviceaccount:platform:gateway
```

サービス専用テナントで EnsureServiceIdentity を呼び、返った identity ID に EnsureClient で svc-gateway を紐付けます。grant_types に `urn:ietf:params:oauth:grant-type:token-exchange` を指定します。

- private_key_jwt では公開 JWKS を登録し、gateway の privateKey に P-256 PKCS#8 PEM を指定します。workload_issuer と workload_clients は省略できます。
- workload_token では privateKey を削除し、workloadToken に ZeroID issuer を audience とする projected SA token のパスを指定します。Kubernetes API 用の tokenFile とは別にマウントします。

## 検証

```sh
go test -race ./...
go vet ./...
./integration.sh ../../zeroid
```

統合テストは Linux (memfd) と Docker が必要です。ZeroID の tests/integration を Go overlay で利用し、PostgreSQL、模擬 workload issuer、ZeroID、gateway、模擬 MCP サーバを起動します。
