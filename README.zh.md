# cmlopensdk 使用说明

`cmlopensdk` 是用于调用 CML Open API 的服务端 Go SDK。它只覆盖公开 Open API 客户端协议：App 登录签名、App token 生命周期、标准请求头、trace 透传、续期 token 吸收和业务 API 调用。

本文只说明 SDK 用法。

## 安装

```bash
go get github.com/wangWenCn/cmlopensdk
```

## SDK 负责什么

- 构造并签名 `POST /open/login` 请求。
- 在内存中保存登录返回的 App token。
- 在 token 接近过期时调用 `POST /open/token/refresh`。
- 自动发送 `Authorization: Bearer <app token>`。
- 自动发送 `X-Camellia-Principal-Type: app`。
- 透传或生成 `X-Trace-Id`。
- 吸收响应头中的续期 token：
  - `X-Renewed-Token`
  - `X-Renewed-Expires-At`
- 业务请求遇到 `401 Unauthorized` 后，自动刷新或重新登录并重试一次。
- 将 RAS/Open API not-ready 响应暴露为可识别的临时错误，调用方可以退避重试，而不是误判为凭证错误。

SDK 不定义具体业务 API。业务请求就是调用你的 Open API 服务暴露出来的普通 HTTP 路径。

## 最小示例

```go
package main

import (
    "context"
    "fmt"
    "net/http"

    cmlsdk "github.com/wangWenCn/cmlopensdk"
)

func main() {
    client, err := cmlsdk.New(cmlsdk.Config{
        AuthBaseURL: "https://api.example.com",
        APIBaseURL:  "https://api.example.com",
        AppID:       "your-app-id",
        Seckey:      "your-app-seckey",
        DomCode:     "open",
        OrgID:       1001,
        HasOrgID:    true,
    })
    if err != nil {
        panic(err)
    }

    result, err := client.Call(
        context.Background(),
        http.MethodPost,
        "/example/info/list",
        []byte(`{"page":1,"size":10}`),
        cmlsdk.WithTraceID("trace_example_001"),
    )
    if err != nil {
        panic(err)
    }

    fmt.Println(result.StatusCode)
    fmt.Println(string(result.Body))
}
```

## 配置项

```go
type Config struct {
    AuthBaseURL   string
    APIBaseURL    string
    LoginPath     string
    RefreshPath   string
    AppID         string
    Seckey        string
    DomCode       string
    OrgID         uint64
    HasOrgID      bool
    HTTPClient    *http.Client
    Timeout       time.Duration
    RefreshBefore time.Duration
    Now           func() time.Time
    Nonce         func() (string, error)
}
```

必填项：

- `AuthBaseURL`：`/open/login` 和 `/open/token/refresh` 的基础地址。
- `APIBaseURL`：业务 Open API 的基础地址。为空时使用 `AuthBaseURL`。
- `AppID`：App 凭证 ID。
- `Seckey`：App 凭证密钥。只能保存在服务端。
- `DomCode`：Open API 凭证使用的域代码。

组织范围：

- 凭证绑定组织或服务端要求组织上下文时，设置 `OrgID` 并将 `HasOrgID` 设为 `true`。
- 凭证不使用组织范围时，保持 `HasOrgID=false`。

可选项：

- `LoginPath`：默认 `/open/login`。
- `RefreshPath`：默认 `/open/token/refresh`。
- `HTTPClient`：自定义 HTTP 客户端。
- `Timeout`：未传入 `HTTPClient` 时使用的默认超时时间。
- `RefreshBefore`：token 过期前多久开始尝试刷新，默认一分钟。
- `Now` 和 `Nonce`：主要用于可重复测试。

## 显式登录

多数场景直接调用 `Call` 即可，SDK 会自动登录。需要验证凭证或查看登录元信息时再显式调用：

```go
login, err := client.Login(ctx)
if err != nil {
    return err
}
fmt.Println(login.AppID, login.ExpiresAt)
```

诊断场景可使用 `LoginRaw` 获取 HTTP 元信息：

```go
login, meta, err := client.LoginRaw(ctx, "trace_login_001")
_ = login
_ = meta
_ = err
```

## Token 刷新

业务请求前，如果 token 接近过期，SDK 会自动刷新。也可以手动刷新：

```go
verify, err := client.Refresh(ctx)
if err != nil {
    return err
}
client.ApplyRenew(verify.Renew)
```

也可以读取或预置 token：

```go
token, expiresAt := client.TokenSnapshot()
client.SetToken(token, expiresAt)
```

## 业务调用

需要 SDK 读取并返回响应体时使用 `Call`：

```go
result, err := client.Call(ctx, "POST", "/example/info/create", []byte(`{"name":"demo"}`))
if err != nil {
    return err
}
fmt.Println(result.TraceID, result.StatusCode, result.Duration)
```

需要原始 `*http.Response` 时使用 `Do`：

```go
resp, err := client.Do(ctx, "GET", "/example/status", nil)
if err != nil {
    return err
}
defer resp.Body.Close()
```

请求选项示例：

```go
result, err := client.Call(
    ctx,
    "POST",
    "/example/info/list",
    []byte(`{"page":1}`),
    cmlsdk.WithTraceID("trace_business_001"),
    cmlsdk.WithHeader("X-Client-Name", "demo-client"),
    cmlsdk.WithMaxResponseBytes(2*1024*1024),
)
```

## 登录签名辅助方法

SDK 暴露了用于测试或诊断工具的签名辅助方法：

```go
req, err := cmlsdk.BuildAppLoginRequest(cmlsdk.LoginInput{
    AppID:    "your-app-id",
    Seckey:   "your-app-seckey",
    DomCode:  "open",
    OrgID:    1001,
    HasOrgID: true,
})
```

规范字符串格式：

```text
appId
domCode
orgId
timestamp
nonce
```

签名算法是 `base64(HMAC-SHA256(seckey, canonicalString))`。

## 错误与响应处理

- 登录和刷新接口遇到非 2xx HTTP 状态时返回 error。
- 标准响应 envelope 中 `code` 非 0 时返回 Go error。
- RAS/Open API 未就绪错误码 `290506`、`290403`、`290501` 会作为临时错误返回。调用方可用 `IsTemporary(err)` 或 `IsNotReady(err)` 判断是否退避重试、告警，或是否真的要标记凭证无效。
- 如果刷新接口返回临时 not-ready，而本地缓存 token 仍在已知过期时间内，SDK 会继续使用当前 token 发起业务请求，并把后续刷新交给下一次重试窗口。
- `Call` 调用业务接口时返回原始 HTTP 状态和响应体，由调用方解释业务 payload。
- 遇到 `401 Unauthorized` 时，SDK 会关闭原响应体，刷新或重新登录，然后重试一次。如果恢复过程返回临时 not-ready，SDK 会停止恢复循环并返回该临时错误。

## 安全规则

- 只在可信服务端代码中使用本 SDK。
- 不要把 `Seckey` 放到浏览器代码、移动端、日志、URL query、截图或前端构建产物中。
- 非本地开发环境优先使用 HTTPS。
- 同一 App 凭证尽量复用一个 `Client`，让 token 刷新状态共享。
- 需要跨系统排查时，通过 `WithTraceID` 传入调用链 trace ID。
