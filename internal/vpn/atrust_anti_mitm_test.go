package vpn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAntiMITMFailsClosedOnTamperedOrRejectedResponse(t *testing.T) {
	const (
		mod       = "mod123"
		exp       = "65537"
		challenge = "chal456"
	)
	signKey := deriveTestSignKey(mod, exp, challenge)

	for _, tc := range []struct {
		name    string
		reply   string
		badSig  bool
		wantErr string
	}{
		{name: "valid", reply: `{"code":0,"data":{"nonce":"$nonce"}}`},
		{name: "quoted success", reply: `{"code":"0","data":{"nonce":"$nonce"}}`},
		{name: "missing code", reply: `{"data":{"nonce":"$nonce"}}`, wantErr: "状态码"},
		{name: "null code", reply: `{"code":null,"data":{"nonce":"$nonce"}}`, wantErr: "状态码"},
		{name: "missing nonce", reply: `{"code":0}`, wantErr: "nonce"},
		{name: "invalid success data", reply: `{"code":0,"data":[]}`, wantErr: "nonce"},
		{name: "nonce mismatch", reply: `{"code":0,"data":{"nonce":"TAMPERED"}}`, wantErr: "nonce"},
		{name: "session not found", reply: `{"code":10000004,"data":{"nonce":"$nonce"}}`, wantErr: "10000004"},
		{name: "mitm rejection without nonce", reply: `{"code":10000008}`, wantErr: "10000008"},
		{name: "quoted rejection with string data", reply: `{"code":"10000008","data":""}`, wantErr: "10000008"},
		{name: "rejection with array data", reply: `{"code":10000004,"data":[]}`, wantErr: "10000004"},
		{name: "other rejection with matching nonce", reply: `{"code":12345,"data":{"nonce":"$nonce"}}`, wantErr: "12345"},
		{name: "bad signature", reply: `{"code":0,"data":{"nonce":"$nonce"}}`, badSig: true, wantErr: "签名"},
		{name: "unverified rejection", reply: `{"code":10000008}`, badSig: true, wantErr: "签名"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code": 0,
						"data": map[string]any{
							"isLogin": 0,
							"antiMITMAttackData": map[string]any{
								"enable":          1,
								"antiMITMRequest": false,
								"devicePubKeyMod": mod,
								"devicePubKeyExp": exp,
								"challenge":       challenge,
								"ticket":          `tk-"1`,
							},
						},
					})
				case "/controller/v1/public/antiMITMRequest":
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						t.Errorf("read verification request: %v", err)
						return
					}
					assertControllerSignature(t, r, signKey, raw)
					var req struct {
						Nonce  string `json:"nonce"`
						Ticket string `json:"ticket"`
					}
					if err := json.Unmarshal(raw, &req); err != nil {
						t.Errorf("invalid JSON payload: %v", err)
						http.Error(w, "bad json", http.StatusBadRequest)
						return
					}
					if req.Ticket != `tk-"1` {
						t.Errorf("ticket = %q, want escaped JSON round-trip", req.Ticket)
					}
					if len(req.Nonce) != 64 {
						t.Errorf("request nonce length = %d, want 64", len(req.Nonce))
					}
					body := []byte(strings.ReplaceAll(tc.reply, "$nonce", req.Nonce))
					mac := hmac.New(sha256.New, signKey)
					mac.Write(body)
					sig := hex.EncodeToString(mac.Sum(nil))
					if tc.badSig {
						sig = strings.Repeat("0", len(sig))
					}
					w.Header().Set("X-Response-Sig", sig)
					_, _ = w.Write(body)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			sess := newATrustPwdSession(strings.TrimPrefix(srv.URL, "https://"), nil, nil)
			_, err := sess.authConfig(t.Context())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("authConfig err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestATrustNonceIsRandom64Hex(t *testing.T) {
	a, err := atrustNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, err := atrustNonce()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 || len(b) != 64 || a == b {
		t.Fatalf("expected distinct 64-char hex nonces, got %q and %q", a, b)
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatalf("nonce is not valid hex: %v", err)
	}
}
