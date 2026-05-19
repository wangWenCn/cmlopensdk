package cmlsdk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientAutoLoginCallAndApplyRenewHeaders(t *testing.T) {
	const (
		appID        = "third-party-app"
		seckey       = "plain-secret"
		initialToken = "initial-token"
		renewedToken = "renewed-token"
	)
	var loginTraceID string
	var businessTraceID string
	var businessAuthorization string
	var principalType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case DefaultLoginPath:
			loginTraceID = r.Header.Get(HeaderTraceID)
			var body AppLoginRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode login body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body.AppID != appID || body.DomCode != "open" {
				t.Errorf("bad login body: %#v", body)
			}
			if body.OrgID == nil || *body.OrgID != 7 {
				t.Errorf("org id = %#v, want 7", body.OrgID)
			}
			canonical := BuildAppLoginCanonicalString(appID, "open", 7, true, body.Timestamp, body.Nonce)
			if body.Signature != SignCanonical(seckey, canonical) {
				t.Errorf("signature mismatch")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"appId":"` + appID + `","orgId":7,"domCode":"open","token":"` + initialToken + `","expiresAt":1893456000}}`))
		case "/hellocamellia/info/list":
			businessTraceID = r.Header.Get(HeaderTraceID)
			businessAuthorization = r.Header.Get("Authorization")
			principalType = r.Header.Get(HeaderPrincipalType)
			w.Header().Set(HeaderRenewedToken, renewedToken)
			w.Header().Set(HeaderRenewedExpiry, "1893457000")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := New(Config{
		AuthBaseURL: server.URL,
		APIBaseURL:  server.URL,
		AppID:       appID,
		Seckey:      seckey,
		DomCode:     "open",
		OrgID:       7,
		HasOrgID:    true,
		Nonce: func() (string, error) {
			return "nonce_fixed", nil
		},
		Now: func() time.Time {
			return time.Unix(1779120000, 0)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := client.Call(context.Background(), http.MethodPost, "/hellocamellia/info/list", []byte(`{"page":1}`), WithTraceID("trace_test"))
	if err != nil {
		t.Fatal(err)
	}
	if result.StatusCode != http.StatusOK || !strings.Contains(string(result.Body), `"ok"`) {
		t.Fatalf("unexpected result: %#v body=%s", result, result.Body)
	}
	if loginTraceID != "trace_test" || businessTraceID != "trace_test" {
		t.Fatalf("trace not propagated, login=%q business=%q", loginTraceID, businessTraceID)
	}
	if businessAuthorization != "Bearer "+initialToken {
		t.Fatalf("authorization = %q", businessAuthorization)
	}
	if principalType != PrincipalTypeApp {
		t.Fatalf("principal type = %q", principalType)
	}
	token, expiresAt := client.TokenSnapshot()
	if token != renewedToken || expiresAt != 1893457000 {
		t.Fatalf("renew headers not applied: token=%q expiresAt=%d", token, expiresAt)
	}
}

func TestRefreshBeforeBusinessCall(t *testing.T) {
	const (
		oldToken = "old-token"
		newToken = "new-token"
	)
	var refreshCalled bool
	var businessAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case DefaultRefreshPath:
			refreshCalled = true
			if got := r.Header.Get("Authorization"); got != "Bearer "+oldToken {
				t.Errorf("refresh authorization = %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"principalType":"app","renew":{"renewed":true,"token":"` + newToken + `","expiresAt":2000}}}`))
		case "/business":
			businessAuthorization = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := New(Config{
		AuthBaseURL:   server.URL,
		APIBaseURL:    server.URL,
		AppID:         "app",
		Seckey:        "secret",
		DomCode:       "open",
		RefreshBefore: time.Minute,
		Now: func() time.Time {
			return time.Unix(1000, 0)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken(oldToken, 1010)

	if _, err := client.Call(context.Background(), http.MethodPost, "/business", nil); err != nil {
		t.Fatal(err)
	}
	if !refreshCalled {
		t.Fatalf("refresh should be called before near-expiry business call")
	}
	if businessAuthorization != "Bearer "+newToken {
		t.Fatalf("business authorization = %q", businessAuthorization)
	}
}
