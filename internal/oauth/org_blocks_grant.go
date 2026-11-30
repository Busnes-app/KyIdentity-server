package oauth

import "time"

// SignOrgBlocksGrant mints a purpose-specific assertion, never an OAuth token.
// Its caller must authorize and audit issuance before releasing it.
func (e *Engine) SignOrgBlocksGrant(sub, org, cell, id string, now time.Time) (string, error) {
	return e.keyManager.SignJWTWithType("ky-org-blocks+jwt", map[string]any{
		"iss": e.issuerURL, "sub": sub, "org_id": org, "home_region": cell, "jti": id,
		"aud": "kypost:org_blocks", "token_use": "org_blocks_grant",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	})
}
