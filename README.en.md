# cmlopensdk Usage Guide

`cmlopensdk` is a server-side Go SDK for calling CML Open API endpoints with an app credential. It focuses only on the public Open API client protocol: app login signing, app-token lifecycle, standard request headers, trace propagation, renewed-token absorption, and business API calls.

This document intentionally covers SDK usage only.

## Install

```bash
go get github.com/wangWenCn/cmlopensdk
```

## What The SDK Does

- Builds and signs `POST /open/login` requests.
- Stores the returned app token in memory.
- Calls `POST /open/token/refresh` when the token is near expiry.
- Sends `Authorization: Bearer <app token>`.
- Sends `X-Camellia-Principal-Type: app`.
- Propagates or generates `X-Trace-Id`.
- Applies renewed-token response headers:
  - `X-Renewed-Token`
  - `X-Renewed-Expires-At`
- Retries one business request after `401 Unauthorized` by refreshing or logging in again.
- Exposes RAS/Open API not-ready responses as typed temporary errors so callers can back off instead of treating them as bad credentials.

The SDK does not define your business API schema. Business requests are normal HTTP calls to paths exposed by your Open API service.

## Minimal Example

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

## Configuration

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

Required fields:

- `AuthBaseURL`: base URL for `/open/login` and `/open/token/refresh`.
- `APIBaseURL`: base URL for business Open API calls. If empty, it uses `AuthBaseURL`.
- `AppID`: app credential ID.
- `Seckey`: app credential secret. Keep it server-side only.
- `DomCode`: domain code used by the Open API credential.

Organization scope:

- Set `OrgID` and `HasOrgID=true` when the credential is bound to an organization or when the Open API service requires an organization context.
- Leave `HasOrgID=false` for credentials that do not use an organization scope.

Optional fields:

- `LoginPath`: defaults to `/open/login`.
- `RefreshPath`: defaults to `/open/token/refresh`.
- `HTTPClient`: custom HTTP client.
- `Timeout`: default timeout when `HTTPClient` is nil.
- `RefreshBefore`: how early the SDK tries to refresh a token before expiry. Default is one minute.
- `Now` and `Nonce`: mainly useful for deterministic tests.

## Explicit Login

Most callers can let `Call` log in automatically. Use `Login` only when you need to verify credentials or show login metadata:

```go
login, err := client.Login(ctx)
if err != nil {
    return err
}
fmt.Println(login.AppID, login.ExpiresAt)
```

For diagnostics, `LoginRaw` also returns HTTP metadata:

```go
login, meta, err := client.LoginRaw(ctx, "trace_login_001")
_ = login
_ = meta
_ = err
```

## Token Refresh

The SDK refreshes automatically before business calls when the token is near expiry. You can also refresh manually:

```go
verify, err := client.Refresh(ctx)
if err != nil {
    return err
}
client.ApplyRenew(verify.Renew)
```

You can inspect or preload token state:

```go
token, expiresAt := client.TokenSnapshot()
client.SetToken(token, expiresAt)
```

## Business Calls

Use `Call` when you want the SDK to read and return the response body:

```go
result, err := client.Call(ctx, "POST", "/example/info/create", []byte(`{"name":"demo"}`))
if err != nil {
    return err
}
fmt.Println(result.TraceID, result.StatusCode, result.Duration)
```

Use `Do` when you need the raw `*http.Response`:

```go
resp, err := client.Do(ctx, "GET", "/example/status", nil)
if err != nil {
    return err
}
defer resp.Body.Close()
```

Request options:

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

## Login Signature Helpers

The SDK exposes helpers for tests or diagnostic tools:

```go
req, err := cmlsdk.BuildAppLoginRequest(cmlsdk.LoginInput{
    AppID:    "your-app-id",
    Seckey:   "your-app-seckey",
    DomCode:  "open",
    OrgID:    1001,
    HasOrgID: true,
})
```

Canonical string format:

```text
appId
domCode
orgId
timestamp
nonce
```

The signature is `base64(HMAC-SHA256(seckey, canonicalString))`.

## Errors And Response Handling

- Login and refresh calls return an error when the HTTP status is not 2xx.
- Standard response envelopes with non-zero `code` are returned as Go errors.
- RAS/Open API readiness codes `290506`, `290403`, and `290501` are typed temporary errors. Use helpers such as `IsTemporary(err)` or `IsNotReady(err)` before deciding whether to retry, alert, or mark credentials invalid.
- If refresh returns a temporary not-ready error while the cached token is still within its observed expiry, the SDK keeps using the current token for business calls and lets the caller retry refresh later.
- Business calls through `Call` return the raw HTTP status and body. The caller decides how to interpret business payloads.
- On `401 Unauthorized`, the SDK drains and closes the response body, refreshes or logs in once, and retries the request once. If the recovery attempt returns a temporary not-ready error, the SDK stops the recovery loop and returns that typed error.

## Security Rules

- Use this SDK only from trusted server-side code.
- Never put `Seckey` in browser code, mobile apps, logs, query strings, screenshots, or frontend build artifacts.
- Prefer HTTPS outside local development.
- Reuse one `Client` per app credential where practical so token refresh state is shared.
- Pass a trace ID from your request context when you need cross-system troubleshooting.
