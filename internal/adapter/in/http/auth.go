package http

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	grpcout "github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/grpc"
	"github.com/golang-jwt/jwt/v5"
)

// AuthClaims represents cryptographically verified JWT claims for Zero-Trust multi-tenancy.
type AuthClaims struct {
	jwt.RegisteredClaims
	Subject  string   `json:"sub"`
	TenantID string   `json:"tenant_id"`
	Role     string   `json:"role"`
	Roles    []string `json:"roles"`
	Email    string   `json:"email"`
}

var (
	errInvalidJWT       = errors.New("invalid or unverified JWT signature")
	errMissingAuth      = errors.New("missing authentication credentials")
	errMissingJWTConfig = errors.New("JWT verification key is not configured")
)

const localDevFallbackSigningKey = "pfm-local-dev-ephemeral-hs256-key-do-not-use-in-prod"

// isLocalDevEnvironment returns true ONLY when APP_ENV is explicitly set to "local" or "development".
// Empty or unrecognized APP_ENV values are treated as NON-local (fail-closed secure by default).
func isLocalDevEnvironment() bool {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	return env == "local" || env == "development"
}

func resolveLocalDevSigningKey() string {
	if secret := strings.TrimSpace(os.Getenv("JWT_SECRET")); secret != "" {
		return secret
	}
	return localDevFallbackSigningKey
}

func resolveJWTVerificationKey(token *jwt.Token) (any, error) {
	alg := token.Method.Alg()
	if strings.EqualFold(alg, "none") || alg == "" {
		return nil, fmt.Errorf("%w: unsigned alg %q rejected", errInvalidJWT, alg)
	}
	switch alg {
	case jwt.SigningMethodRS256.Alg():
		pemBytes := []byte(strings.TrimSpace(os.Getenv("JWT_PUBLIC_KEY_PEM")))
		if len(pemBytes) == 0 {
			return nil, errMissingJWTConfig
		}
		var pub *rsa.PublicKey
		pub, err := jwt.ParseRSAPublicKeyFromPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid RSA public key: %w", err)
		}
		return pub, nil
	case jwt.SigningMethodES256.Alg():
		pemBytes := []byte(strings.TrimSpace(os.Getenv("JWT_PUBLIC_KEY_PEM")))
		if len(pemBytes) == 0 {
			return nil, errMissingJWTConfig
		}
		var pub *ecdsa.PublicKey
		pub, err := jwt.ParseECPublicKeyFromPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid ECDSA public key: %w", err)
		}
		return pub, nil
	case jwt.SigningMethodHS256.Alg():
		secret := strings.TrimSpace(os.Getenv("JWT_SECRET"))
		if secret == "" {
			if isLocalDevEnvironment() {
				secret = localDevFallbackSigningKey
			} else {
				return nil, errMissingJWTConfig
			}
		}
		return []byte(secret), nil
	default:
		return nil, fmt.Errorf("%w: unsupported algorithm %q", errInvalidJWT, alg)
	}
}

// verifySignedJWT strictly validates the JWT cryptographic signature (RS256, ES256, or HS256),
// expiration (exp), not-before (nbf), issuer (iss when JWT_ISSUER is configured), and audience
// (aud when JWT_AUDIENCE is configured). Unsigned, expired, not-yet-valid, or tampered tokens
// are unconditionally rejected.
func verifySignedJWT(tokenStr string) (*AuthClaims, error) {
	const leeway = 30 * time.Second
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "ES256", "HS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(leeway),
	}
	if expectedIss := strings.TrimSpace(os.Getenv("JWT_ISSUER")); expectedIss != "" {
		opts = append(opts, jwt.WithIssuer(expectedIss))
	}
	if expectedAud := strings.TrimSpace(os.Getenv("JWT_AUDIENCE")); expectedAud != "" {
		opts = append(opts, jwt.WithAudience(expectedAud))
	}

	parsed := &AuthClaims{}
	tok, err := jwt.ParseWithClaims(tokenStr, parsed, resolveJWTVerificationKey, opts...)
	if err != nil || tok == nil || !tok.Valid {
		return nil, fmt.Errorf("%w: %v", errInvalidJWT, err)
	}
	now := time.Now()
	if parsed.NotBefore != nil && now.Add(leeway).Before(parsed.NotBefore.Time) {
		return nil, fmt.Errorf("%w: token not yet valid (nbf)", errInvalidJWT)
	}
	if parsed.Subject == "" && parsed.RegisteredClaims.Subject != "" {
		parsed.Subject = parsed.RegisteredClaims.Subject
	}
	if parsed.Role == "" && len(parsed.Roles) > 0 {
		parsed.Role = parsed.Roles[0]
	}
	parsed.TenantID = strings.TrimSpace(parsed.TenantID)
	parsed.Subject = strings.TrimSpace(parsed.Subject)
	parsed.Role = strings.ToUpper(strings.TrimSpace(parsed.Role))
	return parsed, nil
}

func extractAuthClaims(r *http.Request) (*AuthClaims, error) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader != "" {
		if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			return nil, errInvalidJWT
		}
		token := strings.TrimSpace(authHeader[7:])
		if token == "" {
			return nil, errInvalidJWT
		}
		if strings.Count(token, ".") == 2 {
			// Strict cryptographic JWT verification: tenant_id, sub, and role are sourced EXCLUSIVELY from verified JWT claims.
			return verifySignedJWT(token)
		}
		if !isLocalDevEnvironment() {
			return nil, errInvalidJWT
		}
		// Simple opaque dev tokens are strictly restricted to explicit APP_ENV=local|development.
		claims := &AuthClaims{}
		switch strings.ToLower(token) {
		case "dev-admin-token":
			claims.Role = "PLATFORM_ADMIN"
			claims.Subject = "00000000-0000-0000-0000-000000000001"
		case "dev-token-tenant-a":
			claims.Role = "OWNER"
			claims.TenantID = "11111111-1111-1111-1111-111111111111"
			claims.Subject = "11111111-1111-1111-1111-111111111112"
		case "dev-token-tenant-b":
			claims.Role = "OWNER"
			claims.TenantID = "22222222-2222-2222-2222-222222222222"
			claims.Subject = "22222222-2222-2222-2222-222222222222"
		case "dev-viewer-tenant-a":
			claims.Role = "VIEWER"
			claims.TenantID = "11111111-1111-1111-1111-111111111111"
			claims.Subject = "11111111-1111-1111-1111-111111111113"
		default:
			return nil, errInvalidJWT
		}
		return claims, nil
	}

	// Fail closed outside explicit APP_ENV=local|development when Authorization header is absent.
	if !isLocalDevEnvironment() {
		return nil, errMissingAuth
	}

	// Explicit local/development mode only: allow dev identity headers when provided.
	role := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-User-Role")))
	uid := strings.TrimSpace(r.Header.Get("X-User-Id"))
	tid := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	if role == "" && uid == "" && tid == "" {
		return nil, errMissingAuth
	}
	claims := &AuthClaims{
		Role:     role,
		Subject:  uid,
		TenantID: tid,
	}
	if claims.Role == "" && claims.TenantID != "" {
		claims.Role = "OWNER"
	}
	if claims.Subject == "" {
		switch {
		case claims.TenantID == "22222222-2222-2222-2222-222222222222":
			claims.Subject = "22222222-2222-2222-2222-222222222222"
		case strings.EqualFold(claims.Role, "PLATFORM_ADMIN"):
			claims.Subject = "00000000-0000-0000-0000-000000000001"
		case strings.EqualFold(claims.Role, "VIEWER"):
			claims.Subject = "11111111-1111-1111-1111-111111111113"
		default:
			claims.Subject = "11111111-1111-1111-1111-111111111112"
		}
	}
	return claims, nil
}

func (s *Server) requirePlatformAdmin(w http.ResponseWriter, r *http.Request) (*AuthClaims, bool) {
	claims, err := extractAuthClaims(r)
	if err != nil || claims == nil {
		writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
			"error": "unauthorized: valid authenticated principal required",
		})
		return nil, false
	}

	if claims.Role != "PLATFORM_ADMIN" {
		writeJSONWithETagAndCompression(w, r, http.StatusForbidden, map[string]string{
			"error": "forbidden: requires PLATFORM_ADMIN role",
		})
		return nil, false
	}

	return claims, true
}

func (s *Server) requireProfileUser(w http.ResponseWriter, r *http.Request) (*AuthClaims, bool) {
	claims, err := extractAuthClaims(r)
	if err != nil || claims == nil {
		writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
			"error": "unauthorized: valid authenticated principal required",
		})
		return nil, false
	}

	// Zero-Trust LGPD: Platform admin cannot read or write private user profile data
	if claims.Role == "PLATFORM_ADMIN" {
		writeJSONWithETagAndCompression(w, r, http.StatusForbidden, map[string]string{
			"error": "forbidden: platform administrators cannot access private user profile data (Zero-Trust LGPD)",
		})
		return nil, false
	}

	if claims.Role == "" {
		writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
			"error": "unauthorized: missing verified role claim",
		})
		return nil, false
	}

	headerTenantID := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	if headerTenantID != "" && claims.TenantID != "" && !strings.EqualFold(claims.TenantID, headerTenantID) {
		writeJSONWithETagAndCompression(w, r, http.StatusForbidden, map[string]string{
			"error": "forbidden: JWT claims.tenant_id does not match X-Tenant-ID header (OWASP A01 Zero-Trust)",
		})
		return nil, false
	}

	tenantID := strings.TrimSpace(claims.TenantID)
	if tenantID == "" || !reUUID.MatchString(tenantID) {
		writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
			"error": "missing or invalid verified tenant_id claim (Zero-Trust ADR-006)",
		})
		return nil, false
	}
	claims.TenantID = tenantID

	if s.rateLimiter != nil && !s.rateLimiter.Allow(tenantID) {
		w.Header().Set("Retry-After", "60")
		writeJSONWithETagAndCompression(w, r, http.StatusTooManyRequests, map[string]string{
			"error": "tenant rate limit exceeded (ADR-008)",
		})
		return nil, false
	}

	*r = *r.WithContext(grpcout.WithAuthenticatedTenant(r.Context(), tenantID))
	return claims, true
}
