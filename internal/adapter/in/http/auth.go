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
	errMissingJWTConfig = errors.New("JWT verification key is not configured")
)

const localDevFallbackSigningKey = "pfm-local-dev-ephemeral-hs256-key-do-not-use-in-prod"

func isLocalDevEnvironment() bool {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	return env == "" || env == "local" || env == "development"
}

func resolveJWTVerificationKey(token *jwt.Token) (any, error) {
	alg := token.Method.Alg()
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
// expiration (exp), and issuer (iss when JWT_ISSUER is configured). Unsigned or tampered tokens
// are unconditionally rejected.
func verifySignedJWT(tokenStr string) (*AuthClaims, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "ES256", "HS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30 * time.Second),
	}
	if expectedIss := strings.TrimSpace(os.Getenv("JWT_ISSUER")); expectedIss != "" {
		opts = append(opts, jwt.WithIssuer(expectedIss))
	}

	parsed := &AuthClaims{}
	tok, err := jwt.ParseWithClaims(tokenStr, parsed, resolveJWTVerificationKey, opts...)
	if err != nil || tok == nil || !tok.Valid {
		return nil, fmt.Errorf("%w: %v", errInvalidJWT, err)
	}
	if parsed.Subject == "" && parsed.RegisteredClaims.Subject != "" {
		parsed.Subject = parsed.RegisteredClaims.Subject
	}
	if parsed.Role == "" && len(parsed.Roles) > 0 {
		parsed.Role = parsed.Roles[0]
	}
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
			// Strict cryptographic JWT verification: tenant_id is sourced EXCLUSIVELY from verified JWT claims.
			return verifySignedJWT(token)
		}
		if !isLocalDevEnvironment() {
			return nil, errInvalidJWT
		}
		// Simple dev tokens are strictly restricted to local/development test environments.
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
			claims.Role = token
		}
		return claims, nil
	}

	// No Authorization header: only permitted in local/development unit tests via explicit headers.
	claims := &AuthClaims{}
	if isLocalDevEnvironment() {
		if role := strings.TrimSpace(r.Header.Get("X-User-Role")); role != "" {
			claims.Role = role
		}
		if uid := strings.TrimSpace(r.Header.Get("X-User-Id")); uid != "" {
			claims.Subject = uid
		}
		if tid := strings.TrimSpace(r.Header.Get("X-Tenant-ID")); tid != "" {
			claims.TenantID = tid
		}
	}
	if claims.Subject == "" {
		switch claims.TenantID {
		case "22222222-2222-2222-2222-222222222222":
			claims.Subject = "22222222-2222-2222-2222-222222222222"
		default:
			if strings.EqualFold(claims.Role, "PLATFORM_ADMIN") {
				claims.Subject = "00000000-0000-0000-0000-000000000001"
			} else if strings.EqualFold(claims.Role, "VIEWER") {
				claims.Subject = "11111111-1111-1111-1111-111111111113"
			} else {
				claims.Subject = "11111111-1111-1111-1111-111111111112"
			}
		}
	}
	return claims, nil
}

func (s *Server) requirePlatformAdmin(w http.ResponseWriter, r *http.Request) (*AuthClaims, bool) {
	claims, err := extractAuthClaims(r)
	if err != nil {
		writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
			"error": "unauthorized: invalid or expired JWT signature",
		})
		return nil, false
	}
	if claims.Role == "" && r.Header.Get("Authorization") == "" && r.Header.Get("X-User-Role") == "" {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("APP_ENV")), "local") && r.Header.Get("X-Tenant-ID") != "" {
			claims.Role = "OWNER"
		} else {
			writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
				"error": "missing or invalid authorization header (Bearer token required)",
			})
			return nil, false
		}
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
	if err != nil {
		writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
			"error": "unauthorized: invalid or expired JWT signature",
		})
		return nil, false
	}

	// Zero-Trust LGPD: Platform admin cannot read or write user personal/family data
	if claims.Role == "PLATFORM_ADMIN" {
		writeJSONWithETagAndCompression(w, r, http.StatusForbidden, map[string]string{
			"error": "forbidden: platform administrators cannot access private user profile or family data (Zero-Trust LGPD)",
		})
		return nil, false
	}

	if claims.Role == "" && r.Header.Get("Authorization") == "" && r.Header.Get("X-User-Role") == "" {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("APP_ENV")), "local") && r.Header.Get("X-Tenant-ID") != "" {
			claims.Role = "OWNER"
		} else {
			writeJSONWithETagAndCompression(w, r, http.StatusUnauthorized, map[string]string{
				"error": "missing or invalid authorization header (Bearer token required)",
			})
			return nil, false
		}
	}

	headerTenantID := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	if headerTenantID != "" && claims.TenantID != "" && !strings.EqualFold(claims.TenantID, headerTenantID) {
		writeJSONWithETagAndCompression(w, r, http.StatusForbidden, map[string]string{
			"error": "forbidden: JWT claims.tenant_id does not match X-Tenant-ID header (OWASP A01 Zero-Trust)",
		})
		return nil, false
	}
	// Never allow X-Tenant-ID header to supply or override tenant_id when Authorization Bearer JWT is used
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

	return claims, true
}

func (s *Server) requireFamilyOwnerOrMember(w http.ResponseWriter, r *http.Request) (*AuthClaims, bool) {
	claims, ok := s.requireProfileUser(w, r)
	if !ok {
		return nil, false
	}

	if claims.Role == "VIEWER" {
		writeJSONWithETagAndCompression(w, r, http.StatusForbidden, map[string]string{
			"error": "forbidden: VIEWER role cannot modify profile or family settings",
		})
		return nil, false
	}

	return claims, true
}
