package website

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/api/idtoken"
)

func TestValidateGoogleIDTokenPayload(t *testing.T) {
	t.Parallel()

	const aud = "test-client-id"
	claims := func(email, hd string, verified any) map[string]any {
		return map[string]any{"email": email, "hd": hd, "email_verified": verified}
	}

	tests := []struct {
		name          string
		payload       *idtoken.Payload
		wantEmail     string
		wantErr       bool
		wantForbidden bool
	}{
		{"valid https issuer", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("Alice@Google.com", "google.com", true)}, "alice@google.com", false, false},
		{"valid legacy issuer", &idtoken.Payload{Issuer: "accounts.google.com", Audience: aud, Claims: claims("bob@google.com", "google.com", true)}, "bob@google.com", false, false},
		{"nil payload", nil, "", true, false},
		{"wrong audience", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: "other", Claims: claims("a@google.com", "google.com", true)}, "", true, false},
		{"wrong issuer", &idtoken.Payload{Issuer: "https://evil.example", Audience: aud, Claims: claims("a@google.com", "google.com", true)}, "", true, false},
		{"unverified email", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("a@google.com", "google.com", false)}, "", true, true},
		{"non-bool email_verified", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("a@google.com", "google.com", "true")}, "", true, true},
		{"missing hd", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("a@gmail.com", "", true)}, "", true, true},
		{"wrong hd", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("a@google.com", "evil.com", true)}, "", true, true},
		{"non-google email", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("a@gmail.com", "google.com", true)}, "", true, true},
		{"empty local part", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("@google.com", "google.com", true)}, "", true, true},
		{"multiple at signs", &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: aud, Claims: claims("a@b@google.com", "google.com", true)}, "", true, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			email, err := validateGoogleIDTokenPayload(tc.payload, aud)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantForbidden && !errors.Is(err, errForbiddenAccount) {
				t.Errorf("expected errForbiddenAccount, got %v", err)
			}
			if email != tc.wantEmail {
				t.Errorf("email = %q, want %q", email, tc.wantEmail)
			}
		})
	}
}

func TestRequireGoogleAccount_RejectsNonGoogleCookie(t *testing.T) {
	t.Parallel()

	srv := &Server{secretKey: make([]byte, 32)}
	cookieVal, err := srv.encryptCookie(sessionPayload{
		Email:     "attacker@gmail.com",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("encryptCookie failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/triage", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookieVal, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	rec := httptest.NewRecorder()
	srv.requireGoogleAccount(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rec, req)

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("expected 302 -> /login, got %d -> %q", rec.Code, rec.Header().Get("Location"))
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Errorf("expected Cache-Control 'private, no-store', got %q", cc)
	}
}
