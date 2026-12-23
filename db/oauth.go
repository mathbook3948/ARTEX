package db

import (
	"database/sql"
	"errors"
	"time"
)

// ErrOAuthInvalidGrant: the code or token is unknown, expired, used, revoked
// or belongs to another client.
var ErrOAuthInvalidGrant = errors.New("oauth code or token is not valid")

// OAuthCode is an authorization code a signed-in user approved.
type OAuthCode struct {
	ClientID      string
	ClientName    string
	RedirectURI   string
	CodeChallenge string
	Resource      string
}

// OAuthGrant is one MCP client a user connected.
type OAuthGrant struct {
	ID         string    `json:"id"`
	UserID     int64     `json:"-"`
	Username   string    `json:"-"`
	ClientID   string    `json:"-"`
	ClientName string    `json:"client_name"`
	Resource   string    `json:"resource"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// OAuthTokenPair holds the hashes of a new access and refresh token.
type OAuthTokenPair struct {
	Access     []byte
	Refresh    []byte
	AccessTTL  time.Duration
	RefreshTTL time.Duration
}

const (
	// oauthReplayGrace is how long a rotated refresh token still works.
	// Several processes of one client share a stored token and may refresh at
	// the same moment, and a client may lose the answer to a refresh.
	oauthReplayGrace = 30 * time.Second

	oauthPasswordVersion = `COALESCE((SELECT value::bigint FROM settings WHERE key=$1), 0)`

	oauthGrantLive = `g.revoked_at IS NULL AND g.expires_at > now() AND u.disabled_at IS NULL AND g.password_version = ` + oauthPasswordVersion

	oauthGrantCols = `g.id, g.user_id, u.username, g.client_id, g.client_name, g.resource, g.created_at, g.last_used_at, g.expires_at`
)

func scanOAuthGrant(row interface{ Scan(...any) error }, extra ...any) (*OAuthGrant, error) {
	var g OAuthGrant
	dest := []any{&g.ID, &g.UserID, &g.Username, &g.ClientID, &g.ClientName, &g.Resource, &g.CreatedAt, &g.LastUsedAt, &g.ExpiresAt}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOAuthInvalidGrant
		}
		return nil, err
	}
	return &g, nil
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

// CreateOAuthCode stores a code approved in session sessionID. The session and
// the password version are read in the same statement as the insert, and the
// session row stays locked until the code is stored, so a session that is
// ending cannot approve a client. A client approved before a sign-out stays
// connected; a password change or RevokeUserSessions ends it.
// ErrOAuthInvalidGrant: the session is no longer active.
func (d *DB) CreateOAuthCode(hash []byte, c OAuthCode, sessionID, versionKey string, ttl time.Duration) error {
	if err := d.deleteExpiredOAuth(); err != nil {
		return err
	}
	res, err := d.Exec(`INSERT INTO oauth_codes
	(code_hash, user_id, client_id, client_name, redirect_uri, code_challenge, resource, password_version, expires_at)
SELECT $2, u.id, $3, $4, $5, $6, $7, `+oauthPasswordVersion+`, now() + $8 * interval '1 second'
FROM user_sessions s JOIN users u ON u.id = s.user_id
WHERE s.id=$9 AND s.revoked_at IS NULL AND s.expires_at > now() AND u.disabled_at IS NULL
FOR SHARE OF s`,
		versionKey, hash, c.ClientID, c.ClientName, c.RedirectURI, c.CodeChallenge, c.Resource, seconds(ttl), sessionID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrOAuthInvalidGrant
	}
	return nil
}

func (d *DB) deleteExpiredOAuth() error {
	for _, q := range []string{
		`DELETE FROM oauth_codes WHERE expires_at <= now()`,
		`DELETE FROM oauth_tokens WHERE expires_at <= now()`,
		`DELETE FROM oauth_grants WHERE expires_at <= now()`,
	} {
		if _, err := d.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// ExchangeOAuthCode turns a code into grant grantID with its first tokens.
// valid checks the request against the code before anything is written. A code
// that was already exchanged revokes the grant it produced.
func (d *DB) ExchangeOAuthCode(hash []byte, valid func(OAuthCode) bool, grantID string, pair OAuthTokenPair, versionKey string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var c OAuthCode
	var usedBy sql.NullString
	err = tx.QueryRow(`SELECT client_id, client_name, redirect_uri, code_challenge, resource, grant_id
FROM oauth_codes WHERE code_hash=$1 AND expires_at > now() FOR UPDATE`, hash).Scan(
		&c.ClientID, &c.ClientName, &c.RedirectURI, &c.CodeChallenge, &c.Resource, &usedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrOAuthInvalidGrant
	}
	if err != nil {
		return err
	}
	if usedBy.Valid {
		return revokeOAuthReplay(tx, usedBy.String)
	}
	if !valid(c) {
		return ErrOAuthInvalidGrant
	}
	res, err := tx.Exec(`INSERT INTO oauth_grants (id, user_id, client_id, client_name, resource, password_version, expires_at)
SELECT $2, c.user_id, c.client_id, c.client_name, c.resource, c.password_version, now() + $4 * interval '1 second'
FROM oauth_codes c JOIN users u ON u.id = c.user_id
WHERE c.code_hash=$3 AND u.disabled_at IS NULL AND c.password_version = `+oauthPasswordVersion,
		versionKey, grantID, hash, seconds(pair.RefreshTTL))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrOAuthInvalidGrant
	}
	if _, err := tx.Exec(`UPDATE oauth_codes SET grant_id=$2 WHERE code_hash=$1`, hash, grantID); err != nil {
		return err
	}
	if err := insertOAuthTokens(tx, grantID, pair); err != nil {
		return err
	}
	return tx.Commit()
}

// RefreshOAuthToken rotates a refresh token of clientID and extends its grant.
// A token rotated longer than oauthReplayGrace ago revokes the grant.
func (d *DB) RefreshOAuthToken(hash []byte, clientID, resource string, pair OAuthTokenPair, versionKey string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var used, replay bool
	g, err := scanOAuthGrant(tx.QueryRow(`SELECT `+oauthGrantCols+`,
	t.used_at IS NOT NULL, COALESCE(t.used_at < now() - $3 * interval '1 second', FALSE)
FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id JOIN users u ON u.id = g.user_id
WHERE t.token_hash=$2 AND t.kind='refresh' AND t.expires_at > now() AND `+oauthGrantLive+`
FOR UPDATE OF t, g`, versionKey, hash, seconds(oauthReplayGrace)), &used, &replay)
	if err != nil {
		return err
	}
	if g.ClientID != clientID || (resource != "" && g.Resource != resource) {
		return ErrOAuthInvalidGrant
	}
	if replay {
		return revokeOAuthReplay(tx, g.ID)
	}
	if !used {
		if _, err := tx.Exec(`UPDATE oauth_tokens SET used_at=now() WHERE token_hash=$1`, hash); err != nil {
			return err
		}
	}
	if err := insertOAuthTokens(tx, g.ID, pair); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE oauth_grants SET last_used_at=now(), expires_at=now() + $2 * interval '1 second' WHERE id=$1`,
		g.ID, seconds(pair.RefreshTTL)); err != nil {
		return err
	}
	return tx.Commit()
}

func insertOAuthTokens(tx *sql.Tx, grantID string, pair OAuthTokenPair) error {
	_, err := tx.Exec(`INSERT INTO oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES
	($2, $1, 'access', now() + $3 * interval '1 second'),
	($4, $1, 'refresh', now() + $5 * interval '1 second')`,
		grantID, pair.Access, seconds(pair.AccessTTL), pair.Refresh, seconds(pair.RefreshTTL))
	return err
}

// revokeOAuthReplay revokes the grant, commits, and returns
// ErrOAuthInvalidGrant for the caller to pass on.
func revokeOAuthReplay(tx *sql.Tx, grantID string) error {
	if _, err := tx.Exec(`UPDATE oauth_grants SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, grantID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return ErrOAuthInvalidGrant
}

// OAuthGrantByAccessToken returns the live grant of an access token issued for
// resource and when the token expires. last_used_at is written at most once a
// minute.
func (d *DB) OAuthGrantByAccessToken(hash []byte, resource, versionKey string) (*OAuthGrant, time.Time, error) {
	var expires time.Time
	g, err := scanOAuthGrant(d.QueryRow(`SELECT `+oauthGrantCols+`, t.expires_at
FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id JOIN users u ON u.id = g.user_id
WHERE t.token_hash=$2 AND t.kind='access' AND t.expires_at > now() AND g.resource=$3 AND `+oauthGrantLive,
		versionKey, hash, resource), &expires)
	if err != nil {
		return nil, time.Time{}, err
	}
	if _, err := d.Exec(`UPDATE oauth_grants SET last_used_at=now()
WHERE id=$1 AND last_used_at < now() - interval '1 minute'`, g.ID); err != nil {
		return nil, time.Time{}, err
	}
	return g, expires, nil
}

// ListOAuthGrants returns the user's live grants, newest first.
func (d *DB) ListOAuthGrants(userID int64, versionKey string) ([]OAuthGrant, error) {
	rows, err := d.Query(`SELECT `+oauthGrantCols+` FROM oauth_grants g JOIN users u ON u.id = g.user_id
WHERE g.user_id=$2 AND `+oauthGrantLive+` ORDER BY g.created_at DESC, g.id`, versionKey, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OAuthGrant{}
	for rows.Next() {
		g, err := scanOAuthGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

// RevokeOAuthGrant revokes one grant of the user. ok is false when there is no
// such grant or it was already revoked.
func (d *DB) RevokeOAuthGrant(id string, userID int64) (ok bool, err error) {
	return d.revokeOAuth(`UPDATE oauth_grants SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, id, userID)
}

// RevokeOAuthToken revokes the grant an access or refresh token of clientID
// belongs to.
func (d *DB) RevokeOAuthToken(hash []byte, clientID string) (ok bool, err error) {
	return d.revokeOAuth(`UPDATE oauth_grants g SET revoked_at=now() FROM oauth_tokens t
WHERE t.token_hash=$1 AND g.id=t.grant_id AND g.client_id=$2 AND g.revoked_at IS NULL`, hash, clientID)
}

func (d *DB) revokeOAuth(query string, args ...any) (bool, error) {
	res, err := d.Exec(query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
