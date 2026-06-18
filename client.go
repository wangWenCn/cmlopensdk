package cmlsdk

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultLoginPath   = "/open/login"
	DefaultRefreshPath = "/open/token/refresh"

	HeaderTraceID       = "X-Trace-Id"
	HeaderPrincipalType = "X-Camellia-Principal-Type"
	HeaderRenewedToken  = "X-Renewed-Token"
	HeaderRenewedExpiry = "X-Renewed-Expires-At"

	PrincipalTypeApp = "app"
)

const (
	CodeAuthzNotReady       = 290403
	CodeEntitlementNotReady = 290501
	CodeCheckNotReady       = 290506
)

const defaultMaxResponseBytes int64 = 10 * 1024 * 1024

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

type Client struct {
	authBaseURL   *url.URL
	apiBaseURL    *url.URL
	loginPath     string
	refreshPath   string
	appID         string
	seckey        string
	domCode       string
	orgID         uint64
	hasOrgID      bool
	httpClient    *http.Client
	refreshBefore time.Duration
	now           func() time.Time
	nonce         func() (string, error)

	authMu    sync.Mutex
	mu        sync.Mutex
	token     string
	expiresAt int64
}

type AppLoginRequest struct {
	AppID     string  `json:"appId"`
	OrgID     *uint64 `json:"orgId,omitempty"`
	DomCode   string  `json:"domCode"`
	Timestamp int64   `json:"timestamp"`
	Nonce     string  `json:"nonce"`
	Signature string  `json:"signature"`
}

type LoginInput struct {
	AppID     string
	Seckey    string
	DomCode   string
	OrgID     uint64
	HasOrgID  bool
	Timestamp int64
	Nonce     string
}

type AppLoginResp struct {
	AppID     string `json:"appId"`
	OrgID     uint64 `json:"orgId"`
	DomCode   string `json:"domCode"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
}

type TokenRenewResp struct {
	Renewed        bool   `json:"renewed"`
	Token          string `json:"token,omitempty"`
	ExpiresAt      int64  `json:"expiresAt,omitempty"`
	TokenID        string `json:"tokenId,omitempty"`
	GraceExpiresAt int64  `json:"graceExpiresAt,omitempty"`
}

type TokenVerifyResp struct {
	PrincipalType string         `json:"principalType"`
	User          map[string]any `json:"user,omitempty"`
	App           map[string]any `json:"app,omitempty"`
	Renew         TokenRenewResp `json:"renew"`
}

type ResponseMeta struct {
	URL        string
	StatusCode int
	Duration   time.Duration
	Header     http.Header
	Body       []byte
}

type CallResult struct {
	Method     string
	URL        string
	StatusCode int
	Duration   time.Duration
	Header     http.Header
	Body       []byte
	TraceID    string
}

type RequestOption func(*RequestOptions)

type RequestOptions struct {
	TraceID          string
	Headers          map[string]string
	MaxResponseBytes int64
}

type responseEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type Error struct {
	StatusCode int
	Code       int
	Message    string
	URL        string
	Body       []byte
	Temporary  bool
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	message := strings.TrimSpace(e.Message)
	if message == "" {
		message = http.StatusText(e.StatusCode)
	}
	if e.Code != 0 {
		return fmt.Sprintf("open api error: status=%d code=%d message=%s", e.StatusCode, e.Code, message)
	}
	return fmt.Sprintf("open api request failed: status=%d message=%s", e.StatusCode, message)
}

func IsTemporary(err error) bool {
	var sdkErr *Error
	return errors.As(err, &sdkErr) && sdkErr.Temporary
}

func IsNotReady(err error) bool {
	var sdkErr *Error
	if !errors.As(err, &sdkErr) {
		return false
	}
	return isNotReadyCode(sdkErr.Code)
}

func CodeOf(err error) int {
	var sdkErr *Error
	if !errors.As(err, &sdkErr) {
		return 0
	}
	return sdkErr.Code
}

func New(config Config) (*Client, error) {
	authBaseURL, err := parseBaseURL(config.AuthBaseURL, "auth base url")
	if err != nil {
		return nil, err
	}
	apiBaseURL := authBaseURL
	if strings.TrimSpace(config.APIBaseURL) != "" {
		apiBaseURL, err = parseBaseURL(config.APIBaseURL, "api base url")
		if err != nil {
			return nil, err
		}
	}
	appID := strings.TrimSpace(config.AppID)
	if appID == "" {
		return nil, errors.New("appId is required")
	}
	seckey := strings.TrimSpace(config.Seckey)
	if seckey == "" {
		return nil, errors.New("seckey is required")
	}
	domCode := strings.ToLower(strings.TrimSpace(config.DomCode))
	if domCode == "" {
		return nil, errors.New("domCode is required")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		timeout := config.Timeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		httpClient = &http.Client{Timeout: timeout}
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	nonce := config.Nonce
	if nonce == nil {
		nonce = GenerateNonce
	}
	refreshBefore := config.RefreshBefore
	if refreshBefore <= 0 {
		refreshBefore = time.Minute
	}
	return &Client{
		authBaseURL:   authBaseURL,
		apiBaseURL:    apiBaseURL,
		loginPath:     normalizePath(config.LoginPath, DefaultLoginPath),
		refreshPath:   normalizePath(config.RefreshPath, DefaultRefreshPath),
		appID:         appID,
		seckey:        seckey,
		domCode:       domCode,
		orgID:         config.OrgID,
		hasOrgID:      config.HasOrgID && config.OrgID > 0,
		httpClient:    httpClient,
		refreshBefore: refreshBefore,
		now:           now,
		nonce:         nonce,
	}, nil
}

func BuildAppLoginRequest(input LoginInput) (AppLoginRequest, error) {
	appID := strings.TrimSpace(input.AppID)
	if appID == "" {
		return AppLoginRequest{}, errors.New("appId is required")
	}
	seckey := strings.TrimSpace(input.Seckey)
	if seckey == "" {
		return AppLoginRequest{}, errors.New("seckey is required")
	}
	domCode := strings.ToLower(strings.TrimSpace(input.DomCode))
	if domCode == "" {
		return AppLoginRequest{}, errors.New("domCode is required")
	}
	timestamp := input.Timestamp
	if timestamp <= 0 {
		timestamp = time.Now().Unix()
	}
	nonce := strings.TrimSpace(input.Nonce)
	if nonce == "" {
		generatedNonce, err := GenerateNonce()
		if err != nil {
			return AppLoginRequest{}, err
		}
		nonce = generatedNonce
	}
	hasOrgID := input.HasOrgID && input.OrgID > 0
	canonical := BuildAppLoginCanonicalString(appID, domCode, input.OrgID, hasOrgID, timestamp, nonce)
	request := AppLoginRequest{
		AppID:     appID,
		DomCode:   domCode,
		Timestamp: timestamp,
		Nonce:     nonce,
		Signature: SignCanonical(seckey, canonical),
	}
	if hasOrgID {
		orgID := input.OrgID
		request.OrgID = &orgID
	}
	return request, nil
}

func BuildAppLoginCanonicalString(appID string, domCode string, orgID uint64, hasOrgID bool, timestamp int64, nonce string) string {
	orgText := ""
	if hasOrgID && orgID > 0 {
		orgText = strconv.FormatUint(orgID, 10)
	}
	return strings.Join([]string{
		strings.TrimSpace(appID),
		strings.ToLower(strings.TrimSpace(domCode)),
		orgText,
		strconv.FormatInt(timestamp, 10),
		strings.TrimSpace(nonce),
	}, "\n")
}

func SignCanonical(seckey string, canonical string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(seckey)))
	_, _ = mac.Write([]byte(canonical))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func GenerateNonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "nonce_" + hex.EncodeToString(raw), nil
}

func GenerateTraceID() string {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "trace_openapi_" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return "trace_openapi_" + hex.EncodeToString(raw)
}

func WithTraceID(traceID string) RequestOption {
	return func(options *RequestOptions) {
		options.TraceID = strings.TrimSpace(traceID)
	}
}

func WithHeader(key string, value string) RequestOption {
	return func(options *RequestOptions) {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			return
		}
		if options.Headers == nil {
			options.Headers = make(map[string]string)
		}
		options.Headers[key] = value
	}
}

func WithHeaders(headers map[string]string) RequestOption {
	return func(options *RequestOptions) {
		for key, value := range headers {
			WithHeader(key, value)(options)
		}
	}
}

func WithMaxResponseBytes(maxBytes int64) RequestOption {
	return func(options *RequestOptions) {
		options.MaxResponseBytes = maxBytes
	}
}

func (c *Client) Login(ctx context.Context) (AppLoginResp, error) {
	resp, _, err := c.LoginRaw(ctx, "")
	return resp, err
}

func (c *Client) LoginRaw(ctx context.Context, traceID string) (AppLoginResp, ResponseMeta, error) {
	if c == nil {
		return AppLoginResp{}, ResponseMeta{}, errors.New("cmlsdk client is nil")
	}
	nonce, err := c.nonce()
	if err != nil {
		return AppLoginResp{}, ResponseMeta{}, err
	}
	payload, err := BuildAppLoginRequest(LoginInput{
		AppID:     c.appID,
		Seckey:    c.seckey,
		DomCode:   c.domCode,
		OrgID:     c.orgID,
		HasOrgID:  c.hasOrgID,
		Timestamp: c.now().Unix(),
		Nonce:     nonce,
	})
	if err != nil {
		return AppLoginResp{}, ResponseMeta{}, err
	}
	var resp AppLoginResp
	meta, err := c.postEnvelope(ctx, c.authBaseURL, c.loginPath, payload, traceID, "", &resp)
	if err != nil {
		return AppLoginResp{}, meta, err
	}
	if strings.TrimSpace(resp.Token) == "" {
		return AppLoginResp{}, meta, errors.New("app login did not return token")
	}
	c.setToken(resp.Token, resp.ExpiresAt)
	return resp, meta, nil
}

func (c *Client) Refresh(ctx context.Context) (TokenVerifyResp, error) {
	resp, _, err := c.RefreshRaw(ctx, "")
	return resp, err
}

func (c *Client) RefreshRaw(ctx context.Context, traceID string) (TokenVerifyResp, ResponseMeta, error) {
	if c == nil {
		return TokenVerifyResp{}, ResponseMeta{}, errors.New("cmlsdk client is nil")
	}
	token, _ := c.TokenSnapshot()
	if token == "" {
		return TokenVerifyResp{}, ResponseMeta{}, errors.New("app token is empty")
	}
	payload := map[string]string{"principalType": PrincipalTypeApp}
	var resp TokenVerifyResp
	meta, err := c.postEnvelope(ctx, c.authBaseURL, c.refreshPath, payload, traceID, token, &resp)
	if err != nil {
		return TokenVerifyResp{}, meta, err
	}
	c.ApplyRenew(resp.Renew)
	return resp, meta, nil
}

func (c *Client) Call(ctx context.Context, method string, path string, body []byte, opts ...RequestOption) (CallResult, error) {
	options := requestOptions(opts...)
	response, traceID, err := c.do(ctx, method, path, body, options, true)
	if err != nil {
		return CallResult{}, err
	}
	defer response.Body.Close()
	maxBytes := options.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return CallResult{}, err
	}
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
	}
	return CallResult{
		Method:     strings.ToUpper(strings.TrimSpace(method)),
		URL:        response.Request.URL.String(),
		StatusCode: response.StatusCode,
		Duration:   durationFromContext(response.Request.Context()),
		Header:     response.Header.Clone(),
		Body:       data,
		TraceID:    traceID,
	}, nil
}

func (c *Client) Do(ctx context.Context, method string, path string, body []byte, opts ...RequestOption) (*http.Response, error) {
	response, _, err := c.do(ctx, method, path, body, requestOptions(opts...), true)
	return response, err
}

func (c *Client) TokenSnapshot() (string, int64) {
	if c == nil {
		return "", 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token, c.expiresAt
}

func (c *Client) SetToken(token string, expiresAt int64) {
	if c == nil {
		return
	}
	c.setToken(token, expiresAt)
}

func (c *Client) ApplyRenew(renew TokenRenewResp) {
	if c == nil || !renew.Renewed || strings.TrimSpace(renew.Token) == "" {
		return
	}
	c.setToken(renew.Token, renew.ExpiresAt)
}

func (c *Client) ApplyRenewHeaders(header http.Header) {
	if c == nil || header == nil {
		return
	}
	token := strings.TrimSpace(header.Get(HeaderRenewedToken))
	if token == "" {
		return
	}
	expiresAt, _ := strconv.ParseInt(strings.TrimSpace(header.Get(HeaderRenewedExpiry)), 10, 64)
	c.setToken(token, expiresAt)
}

func (c *Client) do(ctx context.Context, method string, path string, body []byte, options RequestOptions, allowRetry bool) (*http.Response, string, error) {
	if c == nil {
		return nil, "", errors.New("cmlsdk client is nil")
	}
	traceID := strings.TrimSpace(options.TraceID)
	if traceID == "" {
		traceID = GenerateTraceID()
	}
	if err := c.ensureToken(ctx, traceID); err != nil {
		return nil, traceID, err
	}
	response, err := c.doOnce(ctx, method, path, body, traceID, options.Headers)
	if err != nil {
		return nil, traceID, err
	}
	c.ApplyRenewHeaders(response.Header)
	if allowRetry && response.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		_ = response.Body.Close()
		if _, _, err := c.RefreshRaw(ctx, traceID); err != nil {
			if IsTemporary(err) {
				return nil, traceID, err
			}
			if _, _, loginErr := c.LoginRaw(ctx, traceID); loginErr != nil {
				return nil, traceID, loginErr
			}
		}
		return c.do(ctx, method, path, body, options, false)
	}
	return response, traceID, nil
}

func (c *Client) doOnce(ctx context.Context, method string, path string, body []byte, traceID string, headers map[string]string) (*http.Response, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	rawURL, err := joinURL(c.apiBaseURL, path)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if len(bytes.TrimSpace(body)) > 0 && method != http.MethodGet && method != http.MethodHead {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set(HeaderTraceID, traceID)
	request.Header.Set(HeaderPrincipalType, PrincipalTypeApp)
	if reader != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	token, _ := c.TokenSnapshot()
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		if strings.TrimSpace(key) != "" && strings.TrimSpace(value) != "" {
			request.Header.Set(strings.TrimSpace(key), strings.TrimSpace(value))
		}
	}
	startedAt := time.Now()
	ctxWithDuration := context.WithValue(request.Context(), durationStartedAtKey{}, startedAt)
	request = request.WithContext(ctxWithDuration)
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	response.Request = response.Request.WithContext(context.WithValue(response.Request.Context(), durationValueKey{}, time.Since(startedAt)))
	return response, nil
}

func (c *Client) ensureToken(ctx context.Context, traceID string) error {
	c.authMu.Lock()
	defer c.authMu.Unlock()

	token, expiresAt := c.TokenSnapshot()
	if token == "" {
		_, _, err := c.LoginRaw(ctx, traceID)
		return err
	}
	if expiresAt <= 0 {
		return nil
	}
	if c.now().Add(c.refreshBefore).Unix() < expiresAt {
		return nil
	}
	if _, _, err := c.RefreshRaw(ctx, traceID); err != nil {
		if IsTemporary(err) {
			if c.now().Unix() < expiresAt {
				return nil
			}
			return err
		}
		if _, _, loginErr := c.LoginRaw(ctx, traceID); loginErr != nil {
			return loginErr
		}
	}
	return nil
}

func (c *Client) postEnvelope(ctx context.Context, baseURL *url.URL, path string, payload any, traceID string, bearerToken string, out any) (ResponseMeta, error) {
	rawURL, err := joinURL(baseURL, path)
	if err != nil {
		return ResponseMeta{}, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return ResponseMeta{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return ResponseMeta{}, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(traceID) != "" {
		request.Header.Set(HeaderTraceID, strings.TrimSpace(traceID))
	}
	if strings.TrimSpace(bearerToken) != "" {
		request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
	}
	startedAt := time.Now()
	response, err := c.httpClient.Do(request)
	duration := time.Since(startedAt)
	if err != nil {
		return ResponseMeta{URL: rawURL, Duration: duration}, err
	}
	defer response.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(response.Body, defaultMaxResponseBytes+1))
	meta := ResponseMeta{
		URL:        rawURL,
		StatusCode: response.StatusCode,
		Duration:   duration,
		Header:     response.Header.Clone(),
		Body:       data,
	}
	if readErr != nil {
		return meta, readErr
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return meta, responseError(meta, data)
	}
	if err := decodeEnvelope(data, out, meta); err != nil {
		return meta, err
	}
	return meta, nil
}

func (c *Client) setToken(token string, expiresAt int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = strings.TrimSpace(token)
	if expiresAt > 0 {
		c.expiresAt = expiresAt
	}
}

func requestOptions(opts ...RequestOption) RequestOptions {
	options := RequestOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	return options
}

func decodeEnvelope(data []byte, out any, meta ResponseMeta) error {
	if out == nil {
		return nil
	}
	if envelope, ok := parseEnvelope(data); ok {
		if envelope.Code != 0 {
			return envelopeError(meta, data, envelope.Code, envelope.Message)
		}
		if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
			return nil
		}
		return json.Unmarshal(envelope.Data, out)
	}
	return json.Unmarshal(data, out)
}

func parseEnvelope(data []byte) (responseEnvelope, bool) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return responseEnvelope{}, false
	}
	if _, exists := probe["code"]; !exists {
		if _, exists = probe["data"]; !exists {
			if _, exists = probe["message"]; !exists {
				return responseEnvelope{}, false
			}
		}
	}
	var envelope responseEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return responseEnvelope{}, false
	}
	return envelope, true
}

func responseError(meta ResponseMeta, data []byte) error {
	if envelope, ok := parseEnvelope(data); ok {
		return envelopeError(meta, data, envelope.Code, envelope.Message)
	}
	message := strings.TrimSpace(string(data))
	if message == "" {
		message = http.StatusText(meta.StatusCode)
	}
	return &Error{
		StatusCode: meta.StatusCode,
		Message:    message,
		URL:        meta.URL,
		Body:       append([]byte(nil), data...),
		Temporary:  isTemporaryStatus(meta.StatusCode),
	}
}

func envelopeError(meta ResponseMeta, data []byte, code int, message string) error {
	message = strings.TrimSpace(message)
	if message == "" {
		message = http.StatusText(meta.StatusCode)
	}
	return &Error{
		StatusCode: meta.StatusCode,
		Code:       code,
		Message:    message,
		URL:        meta.URL,
		Body:       append([]byte(nil), data...),
		Temporary:  isTemporaryCode(code) || isTemporaryStatus(meta.StatusCode),
	}
}

func isTemporaryCode(code int) bool {
	return isNotReadyCode(code)
}

func isNotReadyCode(code int) bool {
	switch code {
	case CodeCheckNotReady, CodeAuthzNotReady, CodeEntitlementNotReady:
		return true
	default:
		return false
	}
}

func isTemporaryStatus(status int) bool {
	switch status {
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout, http.StatusTooManyRequests:
		return true
	default:
		return false
	}
}

func parseBaseURL(raw string, field string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New(field + " must include scheme and host")
	}
	return parsed, nil
}

func normalizePath(value string, fallback string) string {
	path := strings.TrimSpace(value)
	if path == "" {
		path = fallback
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

func joinURL(baseURL *url.URL, path string) (string, error) {
	if baseURL == nil {
		return "", errors.New("base url is nil")
	}
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		parsed, err := url.Parse(path)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return "", errors.New("invalid url: " + path)
		}
		return parsed.String(), nil
	}
	if path == "" {
		return strings.TrimRight(baseURL.String(), "/"), nil
	}
	next := *baseURL
	next.Path = strings.TrimRight(next.Path, "/") + "/" + strings.TrimLeft(path, "/")
	return next.String(), nil
}

type durationStartedAtKey struct{}
type durationValueKey struct{}

func durationFromContext(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	if value, ok := ctx.Value(durationValueKey{}).(time.Duration); ok {
		return value
	}
	if startedAt, ok := ctx.Value(durationStartedAtKey{}).(time.Time); ok {
		return time.Since(startedAt)
	}
	return 0
}
