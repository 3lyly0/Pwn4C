package drone

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Authenticate performs the HMAC-SHA256 challenge-response handshake (§4.1)
func (c *ControlClient) Authenticate(psk string) error {
	resp, err := c.SendCommand("GET_CHALLENGE", nil)
	if err != nil {
		return fmt.Errorf("GET_CHALLENGE: %w", err)
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to request challenge")
	}

	var chal struct {
		Nonce        string `json:"nonce"`
		AuthRequired bool   `json:"auth_required"`
	}
	if err := json.Unmarshal(resp.Data, &chal); err != nil {
		return fmt.Errorf("unmarshal challenge: %w", err)
	}
	if chal.Nonce == "" {
		return fmt.Errorf("empty challenge nonce returned by drone")
	}

	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte(chal.Nonce))
	sig := hex.EncodeToString(mac.Sum(nil))

	authResp, err := c.SendCommand("AUTH", map[string]interface{}{
		"hmac": sig,
	})
	if err != nil {
		return fmt.Errorf("AUTH: %w", err)
	}
	if strings.ToLower(authResp.Status) != "ok" {
		if authResp.Error != nil {
			return fmt.Errorf("%s: %s", authResp.Error.Code, authResp.Error.Message)
		}
		return fmt.Errorf("HMAC rejected by drone")
	}
	return nil
}
