# cmlopensdk

Go client SDK for Camellia third-party Open API calls.

The SDK is for server-side third-party integrations:

```text
third-party server -> camelliaapp /open/* and business APIs -> camelliaras
```

It handles the shared protocol:

- signs and calls `POST /open/login`
- stores the app token in memory
- calls `POST /open/token/refresh`
- sends `Authorization: Bearer <app token>`
- sends `X-Camellia-Principal-Type: app`
- propagates `X-Trace-Id`
- absorbs `X-Renewed-Token` and `X-Renewed-Expires-At`
- retries once after token expiry by refreshing or logging in again

It does not define concrete business APIs. Business calls remain normal HTTP paths such as `/hellocamellia/info/list`.

## Install

```bash
go get github.com/wangWenCn/cmlopensdk
```

## Minimal Usage

```go
package main

import (
	"context"
	"fmt"

	cmlsdk "github.com/wangWenCn/cmlopensdk"
)

func main() {
	client, err := cmlsdk.New(cmlsdk.Config{
		AuthBaseURL: "http://127.0.0.1:8090",
		APIBaseURL:  "http://127.0.0.1:8090",
		AppID:       "third-party-app",
		Seckey:      "plain seckey",
		DomCode:     "open",
		OrgID:       2,
		HasOrgID:    true,
	})
	if err != nil {
		panic(err)
	}

	result, err := client.Call(context.Background(), "POST", "/hellocamellia/info/list", []byte(`{"page":1,"size":10}`))
	if err != nil {
		panic(err)
	}
	fmt.Println(result.StatusCode, string(result.Body))
}
```

Do not use this SDK in browser or mobile client code, because it holds `seckey`.
