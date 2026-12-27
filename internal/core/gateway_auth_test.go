package core

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckGatewayToken(t *testing.T) {
	s := &Server{gatewayAuthTokens: []string{"tok-1", "tok-2"}}

	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{
			name:    "valid bearer token",
			headers: map[string]string{"Authorization": "Bearer tok-1"},
			want:    true,
		},
		{
			name:    "valid bearer token (second in list, lowercase scheme)",
			headers: map[string]string{"Authorization": "bearer tok-2"},
			want:    true,
		},
		{
			name:    "valid api key header",
			headers: map[string]string{"X-API-Key": "tok-2"},
			want:    true,
		},
		{
			name:    "missing all headers",
			headers: map[string]string{},
			want:    false,
		},
		{
			name:    "invalid bearer token",
			headers: map[string]string{"Authorization": "Bearer wrong"},
			want:    false,
		},
		{
			name:    "invalid api key",
			headers: map[string]string{"X-API-Key": "wrong"},
			want:    false,
		},
		{
			name:    "non-bearer authorization",
			headers: map[string]string{"Authorization": "Basic dXNlcjpwYXNz"},
			want:    false,
		},
		{
			name:    "prefix-matching token must not pass",
			headers: map[string]string{"X-API-Key": "tok-1-extra"},
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/gateway/user/mcp", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			assert.Equal(t, tt.want, s.checkGatewayToken(req))
		})
	}
}

func TestApplyAuthTokens(t *testing.T) {
	s := &Server{}

	// empty / whitespace-only tokens are filtered out
	s.applyAuthTokens([]string{"  tok-a  ", "", "   ", "tok-b"})
	assert.Equal(t, []string{"tok-a", "tok-b"}, s.gatewayAuthTokens)

	// empty list disables auth
	s.applyAuthTokens(nil)
	assert.Empty(t, s.gatewayAuthTokens)
}
