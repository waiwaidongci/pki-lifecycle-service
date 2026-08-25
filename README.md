# Enterprise PKI Lifecycle Service

纯Go企业级证书生命周期与信任策略服务。内置内存Repository用于本地验证，接口可替换PostgreSQL、Redis、HSM和消息队列适配器。

## 启动

```bash
go test ./...
go run ./cmd/pkid
```

默认监听`:8091`，设置`PKI_ADDR`可覆盖。也可从任意目录运行`./scripts/run-local.sh`。接口包括`/healthz`、`/readyz`、`/metrics`，CA和模板管理，申请提交/审批/签发，证书吊销与OCSP查询。SIGTERM执行优雅关闭。

示例流程：先POST`/api/v1/cas`和`/api/v1/templates`，再POST`/api/v1/requests`，依次调用`/requests/{id}/approve`和`/requests/{id}/issue`，最后从`/certificates`获取证书并可调用`/certificates/{id}/revoke`。

目录包含`cmd`、`internal`分层、`api/openapi.yaml`、`configs`、`migrations`、`deploy`和`scripts`。源码目标为不少于2000行非测试代码，排除测试、生成物、依赖和构建产物。
