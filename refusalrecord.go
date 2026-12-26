package goclilogin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/oauth2"
)

// refusalRecord notes, beside the refresh lock, the refresh token the issuer
// refused with invalid_grant. That code means the grant is gone: the token was
// revoked, expired, or presented after its rotation. Presenting it again earns
// the same refusal, so every later command on the machine would send one more
// refused request until a person logs in.
//
// The record names the token by its SHA-256 rather than holding it. A login
// stores a new refresh token, whose digest differs, so a login needs to clear
// nothing: check removes a record that names another token.
//
// Only invalid_grant is recorded. Any other code a provider sends, such as
// invalid_client while a client's registration is being fixed, may clear without
// a new login, and a 5xx, a 429 or an unreachable issuer states nothing about the
// grant at all.
type refusalRecord struct {
	// dir is the refresh lock's directory. Empty means no state directory, and
	// then nothing is recorded, as nothing is locked.
	dir      string
	clientID string
}

// recordedRefusal is the file's shape.
type recordedRefusal struct {
	RefreshTokenSHA256 string    `json:"refresh_token_sha256"`
	RefusedAt          time.Time `json:"refused_at"`
	Status             int       `json:"status"`
	ErrorCode          string    `json:"error_code"`
	ErrorDescription   string    `json:"error_description,omitempty"`
}

// refusedEarlier is a refresh that was not sent, because the issuer refused the
// same refresh token before. IsSessionRejected reports it as a refusal.
type refusedEarlier struct{ refusal recordedRefusal }

func (r *refusedEarlier) Error() string {
	return fmt.Sprintf("the identity provider refused this refresh token at %s with %s, so it was not sent again; log in again",
		r.refusal.RefusedAt.Local().Format(time.RFC3339), r.refusal.ErrorCode)
}

func (r refusalRecord) path() string {
	return filepath.Join(r.dir, r.clientID+".refused-refresh-token.json")
}

func refreshTokenDigest(tok *oauth2.Token) string {
	sum := sha256.Sum256([]byte(tok.RefreshToken))
	return hex.EncodeToString(sum[:])
}

// check returns refusedEarlier where the record names stored's refresh token.
// A record naming another token is left from a grant a login replaced, and is
// removed.
func (r refusalRecord) check(stored *oauth2.Token) error {
	if r.dir == "" {
		return nil
	}
	data, err := os.ReadFile(r.path())
	if err != nil {
		return nil
	}
	var refusal recordedRefusal
	if json.Unmarshal(data, &refusal) != nil || refusal.RefreshTokenSHA256 != refreshTokenDigest(stored) {
		_ = os.Remove(r.path())
		return nil
	}
	return &refusedEarlier{refusal: refusal}
}

// record writes the record where err is the issuer refusing stored's refresh
// token with invalid_grant. A record that cannot be written costs only the
// requests it would have saved, so the error is not returned.
func (r refusalRecord) record(stored *oauth2.Token, err error) {
	var refused *oauth2.RetrieveError
	if r.dir == "" || !IsSessionRejected(err) || !errors.As(err, &refused) || refused.ErrorCode != "invalid_grant" {
		return
	}
	data, marshalErr := json.Marshal(recordedRefusal{
		RefreshTokenSHA256: refreshTokenDigest(stored),
		RefusedAt:          time.Now().UTC(),
		Status:             refused.Response.StatusCode,
		ErrorCode:          refused.ErrorCode,
		ErrorDescription:   onTerminalLine(refused.ErrorDescription),
	})
	if marshalErr != nil {
		return
	}
	_ = writeFileAtomically(r.path(), data, 0o700, 0o600)
}
