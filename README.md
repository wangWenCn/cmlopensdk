# cmlopensdk

Server-side Go SDK for CML Open API clients.

- English usage guide: [README.en.md](README.en.md)
- 中文使用说明: [README.zh.md](README.zh.md)

Do not use this SDK in browser or mobile client code. It holds an app seckey and manages app tokens in memory.

RAS/Open API not-ready responses are exposed as typed temporary errors by the SDK. Callers should retry later with backoff instead of treating those responses as bad credentials.
