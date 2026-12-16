package oauth

import (
	"encoding/base64"
	"encoding/json"
	"time"
)

// Separate AEAD contexts prevent substituting a registration, code or refresh
// credential for an access token. The audience includes the canonical MCP URL.
type grant struct {
	Nonce, Client, Redirect, State, Challenge, Verifier, Code, Refresh string `json:",omitempty"`
	Expires                                                            int64
}

func (h Server) binding(kind string) []byte {
	return []byte(kind + "\x00" + h.origin + "/mcp\x00" + h.cfg.ClientID)
}

func (h Server) pack(kind string, g grant, ttl time.Duration) string {
	g.Expires = time.Now().Add(ttl).Unix()
	b, _ := json.Marshal(g)
	return base64.RawURLEncoding.EncodeToString(h.vault.Seal(nil, nil, b, h.binding(kind)))
}

func (h Server) unpack(kind, value string, g *grant) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(b) <= h.vault.Overhead() {
		return false
	}
	raw, err := h.vault.Open(nil, nil, b, h.binding(kind))
	return err == nil && json.Unmarshal(raw, g) == nil && g.Expires > time.Now().Unix()
}
