// Package powersync provides a Go companion for PowerSync Service and
// PowerSync client SDKs (web, Swift, Kotlin, Expo/React Native, Flutter):
// HS256 and RS256 JWT minting/verification, a /.well-known/jwks.json handler,
// a /api/v1/{method} write-batch replay router, typed PUT/PATCH/DELETE CRUD
// dispatch with transaction hooks, and Laravel for Go package integration.
package powersync

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// AlgHS256 is the HMAC-SHA256 JWS algorithm.
	AlgHS256 = "HS256"
	// AlgRS256 is the RSASSA-PKCS1-v1_5 SHA-256 JWS algorithm.
	AlgRS256 = "RS256"

	// DefaultKeyID is the default JWT "kid" header when none is provided.
	DefaultKeyID = "powersync"
	// DefaultTokenTTL is the default lifetime for minted PowerSync client JWTs.
	DefaultTokenTTL = time.Hour
	// DefaultClockSkew is the default leeway when verifying exp/nbf claims.
	DefaultClockSkew = 30 * time.Second
	// DefaultJWKSCacheControl is the default Cache-Control header on /.well-known/jwks.json.
	DefaultJWKSCacheControl = "public, max-age=300"
	// MinHS256SecretBytes is the minimum secret length (256 bits) required for HS256 signing and verification.
	MinHS256SecretBytes = 32
)

var (
	ErrInvalidToken      = errors.New("powersync: invalid jwt")
	ErrExpiredToken      = errors.New("powersync: token expired")
	ErrTokenNotYetValid  = errors.New("powersync: token not yet valid")
	ErrInvalidSignature  = errors.New("powersync: invalid jwt signature")
	ErrInvalidAlgorithm  = errors.New("powersync: unexpected jwt algorithm")
	ErrInvalidAudience   = errors.New("powersync: invalid jwt audience")
	ErrInvalidIssuer     = errors.New("powersync: invalid jwt issuer")
	ErrUnknownKeyID      = errors.New("powersync: unknown jwt key id")
	ErrKeyExpired        = errors.New("powersync: verification key expired")
	ErrEmptySubject      = errors.New("powersync: subject (sub) is required")
	ErrNoSigningKey      = errors.New("powersync: signing key is required")
	ErrWeakSigningSecret = errors.New("powersync: hs256 secret must be at least 32 bytes")
)

// Audience represents a JWT "aud" claim that marshals as a single JSON string
// when it has one value (matching jose / PowerSync conventions) and as an array
// when it has multiple values. Unmarshaling accepts either form.
type Audience []string

func (a Audience) MarshalJSON() ([]byte, error) {
	switch len(a) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(a[0])
	default:
		return json.Marshal([]string(a))
	}
}

func (a *Audience) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single != "" {
			*a = Audience{single}
		} else {
			*a = nil
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("powersync: invalid aud claim: %w", err)
	}
	cleaned := make([]string, 0, len(list))
	for _, entry := range list {
		if entry != "" {
			cleaned = append(cleaned, entry)
		}
	}
	if len(cleaned) == 0 {
		*a = nil
		return nil
	}
	*a = Audience(cleaned)
	return nil
}

// Contains reports whether aud contains target.
func (a Audience) Contains(target string) bool {
	return slices.Contains(a, target)
}

// Claims holds standard PowerSync JWT claims plus arbitrary top-level custom
// parameters accessible inside sync-config.yaml via token_parameters.<key>.
// Numeric values in Parameters are decoded as json.Number so large 64-bit
// integers preserve exact decimal precision across mint/verify round trips.
type Claims struct {
	Subject    string
	Audience   Audience
	Issuer     string
	ID         string
	IssuedAt   time.Time
	NotBefore  time.Time
	ExpiresAt  time.Time
	Parameters map[string]any
}

// TokenReply is the JSON payload returned to PowerSync clients from
// GET /api/powersync/token. ExpiresAt is Unix milliseconds (matching JS Date
// and PowerSync web/mobile connectors).
type TokenReply struct {
	Token           string `json:"token"`
	ExpiresAt       int64  `json:"expiresAt"`
	ExpiresAtSecond int64  `json:"expiresAtSec,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
}

// JWK represents a public JSON Web Key (RFC 7517).
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

// JWKS represents an RFC 7517 JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// SymmetricServiceJWK is the PowerSync service.yaml client_auth.jwks entry for
// local/self-hosted HS256 configs. Never publish this struct on a public HTTP
// JWKS endpoint.
type SymmetricServiceJWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	K   string `json:"k"`
}

// Signer mints and verifies PowerSync JWTs and optionally exposes public JWKS
// keys for /.well-known/jwks.json.
type Signer interface {
	Algorithm() string
	KeyID() string
	Mint(subject string, opts ...MintOption) (TokenReply, error)
	Verify(token string) (*Claims, error)
	PublicJWKS() JWKS
}

// MintOption customizes a single minted PowerSync JWT.
type MintOption func(*mintOptions)

type mintOptions struct {
	ttl        time.Duration
	audience   Audience
	issuer     string
	jti        string
	notBefore  time.Time
	parameters map[string]any
	endpoint   string
	now        time.Time
}

// WithTTL overrides the token lifetime for a single Mint call.
func WithTTL(d time.Duration) MintOption {
	return func(o *mintOptions) {
		if d > 0 {
			o.ttl = d
		}
	}
}

// WithAudience overrides the token audience for a single Mint call.
func WithAudience(aud ...string) MintOption {
	return func(o *mintOptions) {
		o.audience = append([]string(nil), aud...)
	}
}

// WithIssuer overrides the token issuer for a single Mint call.
func WithIssuer(iss string) MintOption {
	return func(o *mintOptions) {
		o.issuer = strings.TrimSpace(iss)
	}
}

// WithJWTID sets the "jti" claim on the minted token.
func WithJWTID(jti string) MintOption {
	return func(o *mintOptions) {
		o.jti = strings.TrimSpace(jti)
	}
}

// WithNotBefore sets the "nbf" claim on the minted token.
func WithNotBefore(t time.Time) MintOption {
	return func(o *mintOptions) {
		o.notBefore = t
	}
}

// WithParameters merges custom top-level claims (token_parameters.* in
// PowerSync sync rules) into the minted token. Reserved JWT claims are stripped.
func WithParameters(params map[string]any) MintOption {
	return func(o *mintOptions) {
		if len(params) == 0 {
			return
		}
		if o.parameters == nil {
			o.parameters = make(map[string]any, len(params))
		}
		for k, v := range params {
			if isReservedJWTClaim(k) {
				continue
			}
			o.parameters[k] = v
		}
	}
}

// WithEndpoint attaches the PowerSync Service URL to TokenReply.Endpoint.
func WithEndpoint(endpoint string) MintOption {
	return func(o *mintOptions) {
		o.endpoint = strings.TrimSpace(endpoint)
	}
}

// WithNow overrides the current clock timestamp for deterministic tests.
func WithNow(now time.Time) MintOption {
	return func(o *mintOptions) {
		o.now = now
	}
}

// SignerConfig configures either an HS256 or RS256 PowerSync JWT signer.
type SignerConfig struct {
	// KeyID is the JWT "kid" header (default: "powersync").
	KeyID string
	// Audience is the default "aud" claim(s) minted and expected on verification.
	Audience []string
	// Issuer is the optional default "iss" claim minted and expected on verification.
	Issuer string
	// Endpoint is the optional PowerSync Service endpoint echoed in TokenReply.
	Endpoint string
	// TTL is the default token lifetime (default: 1h).
	TTL time.Duration
	// ClockSkew is the leeway when verifying exp/nbf (default: 30s).
	ClockSkew time.Duration
	// Now optionally overrides time.Now for deterministic testing.
	Now func() time.Time
}

func (c SignerConfig) normalize() SignerConfig {
	out := c
	out.KeyID = strings.TrimSpace(out.KeyID)
	if out.KeyID == "" {
		out.KeyID = DefaultKeyID
	}
	out.Issuer = strings.TrimSpace(out.Issuer)
	out.Endpoint = strings.TrimSpace(out.Endpoint)
	if out.TTL <= 0 {
		out.TTL = DefaultTokenTTL
	}
	if out.ClockSkew < 0 {
		out.ClockSkew = 0
	} else if out.ClockSkew == 0 {
		out.ClockSkew = DefaultClockSkew
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	if len(out.Audience) > 0 {
		cleaned := make([]string, 0, len(out.Audience))
		for _, a := range out.Audience {
			if s := strings.TrimSpace(a); s != "" {
				cleaned = append(cleaned, s)
			}
		}
		out.Audience = cleaned
	}
	return out
}

type hs256VerificationKey struct {
	secret    []byte
	expiresAt time.Time
}

// HS256Signer mints and verifies PowerSync HS256 JWTs using a shared secret.
// Additional verification secrets can be registered by kid for zero-downtime
// secret rotation.
type HS256Signer struct {
	cfg     SignerConfig
	secret  []byte
	mu      sync.RWMutex
	oldKeys map[string]hs256VerificationKey
}

// NewHS256Signer constructs an HS256 signer from raw secret bytes.
// Secrets shorter than MinHS256SecretBytes (32 bytes) are rejected with ErrWeakSigningSecret.
func NewHS256Signer(secret []byte, cfg SignerConfig) (*HS256Signer, error) {
	if len(secret) < MinHS256SecretBytes {
		return nil, ErrWeakSigningSecret
	}
	cp := append([]byte(nil), secret...)
	return &HS256Signer{
		cfg:     cfg.normalize(),
		secret:  cp,
		oldKeys: make(map[string]hs256VerificationKey),
	}, nil
}

// NewHS256SignerFromBase64URL decodes a base64url (raw or padded) secret string
// matching PowerSync service.yaml's PS_JWT_SECRET_B64URL format.
// Decoded secrets shorter than MinHS256SecretBytes (32 bytes) are rejected with ErrWeakSigningSecret.
func NewHS256SignerFromBase64URL(encoded string, cfg SignerConfig) (*HS256Signer, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, ErrWeakSigningSecret
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(trimmed, "="))
	if err != nil {
		return nil, fmt.Errorf("powersync: decode base64url secret: %w", err)
	}
	return NewHS256Signer(raw, cfg)
}

// AddVerificationKey registers a previous symmetric secret by kid so in-flight
// tokens remain verifiable during secret rotation. Secrets shorter than
// MinHS256SecretBytes (32 bytes) are rejected with ErrWeakSigningSecret.
func (s *HS256Signer) AddVerificationKey(kid string, secret []byte) error {
	return s.AddVerificationKeyWithExpiry(kid, secret, time.Time{})
}

// AddVerificationKeyWithExpiry registers a previous symmetric secret by kid
// that stops being accepted for verification at or after expiresAt. A zero
// expiresAt keeps the key valid until removed. Secrets shorter than
// MinHS256SecretBytes (32 bytes) are rejected with ErrWeakSigningSecret.
func (s *HS256Signer) AddVerificationKeyWithExpiry(kid string, secret []byte, expiresAt time.Time) error {
	kid = strings.TrimSpace(kid)
	if kid == "" || len(secret) < MinHS256SecretBytes {
		return ErrWeakSigningSecret
	}
	var exp time.Time
	if !expiresAt.IsZero() {
		exp = expiresAt.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oldKeys[kid] = hs256VerificationKey{
		secret:    append([]byte(nil), secret...),
		expiresAt: exp,
	}
	return nil
}

func (s *HS256Signer) Algorithm() string { return AlgHS256 }
func (s *HS256Signer) KeyID() string     { return s.cfg.KeyID }

// ServiceYAMLKey returns the symmetric JWK entry needed by self-hosted
// PowerSync service.yaml (`client_auth.jwks.keys`). Do not expose publicly.
func (s *HS256Signer) ServiceYAMLKey() SymmetricServiceJWK {
	return SymmetricServiceJWK{
		Kty: "oct",
		Alg: AlgHS256,
		Kid: s.cfg.KeyID,
		K:   base64.RawURLEncoding.EncodeToString(s.secret),
	}
}

// PublicJWKS intentionally returns an empty key set for HS256 so symmetric
// secrets are never leaked over /.well-known/jwks.json.
func (s *HS256Signer) PublicJWKS() JWKS {
	return JWKS{Keys: []JWK{}}
}

// Mint signs an HS256 JWT for subject.
func (s *HS256Signer) Mint(subject string, opts ...MintOption) (TokenReply, error) {
	signingInput, reply, err := buildSigningInput(AlgHS256, s.cfg, subject, opts...)
	if err != nil {
		return TokenReply{}, err
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	reply.Token = signingInput + "." + sig
	return reply, nil
}

// Verify parses and validates an HS256 JWT signed by this signer.
func (s *HS256Signer) Verify(token string) (*Claims, error) {
	header, signingInput, payloadBytes, sigBytes, err := splitJWT(token)
	if err != nil {
		return nil, err
	}
	if header.Alg != AlgHS256 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrInvalidAlgorithm, header.Alg, AlgHS256)
	}
	key, err := s.resolveKey(header.Kid)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signingInput))
	if !hmac.Equal(mac.Sum(nil), sigBytes) {
		return nil, ErrInvalidSignature
	}
	return parseAndValidateClaims(payloadBytes, s.cfg)
}

func (s *HS256Signer) resolveKey(kid string) ([]byte, error) {
	if kid == "" || kid == s.cfg.KeyID {
		return s.secret, nil
	}
	s.mu.RLock()
	old, ok := s.oldKeys[kid]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, kid)
	}
	if !old.expiresAt.IsZero() && !s.cfg.Now().UTC().Before(old.expiresAt) {
		return nil, fmt.Errorf("%w (%w: %q)", ErrKeyExpired, ErrUnknownKeyID, kid)
	}
	return old.secret, nil
}

type rsaVerificationKey struct {
	pub       *rsa.PublicKey
	expiresAt time.Time
}

// RS256Signer mints and verifies PowerSync RS256 JWTs and publishes RSA public
// keys via PublicJWKS() / JWKSHandler() for PowerSync's jwks_uri integration.
type RS256Signer struct {
	cfg     SignerConfig
	priv    *rsa.PrivateKey
	mu      sync.RWMutex
	pubKeys map[string]rsaVerificationKey
	order   []string
}

// NewRS256Signer creates an RS256 signer from an *rsa.PrivateKey.
func NewRS256Signer(priv *rsa.PrivateKey, cfg SignerConfig) (*RS256Signer, error) {
	if priv == nil {
		return nil, ErrNoSigningKey
	}
	norm := cfg.normalize()
	return &RS256Signer{
		cfg:     norm,
		priv:    priv,
		pubKeys: map[string]rsaVerificationKey{norm.KeyID: {pub: &priv.PublicKey}},
		order:   []string{norm.KeyID},
	}, nil
}

// NewRS256SignerFromPEM parses a PKCS#1 or PKCS#8 PEM-encoded RSA private key
// and returns an RS256Signer.
func NewRS256SignerFromPEM(pemBytes []byte, cfg SignerConfig) (*RS256Signer, error) {
	priv, err := ParseRSAPrivateKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	return NewRS256Signer(priv, cfg)
}

// GenerateRS256Key generates a fresh RSA private key (minimum 2048 bits).
func GenerateRS256Key(bits int) (*rsa.PrivateKey, error) {
	if bits < 2048 {
		bits = 2048
	}
	return rsa.GenerateKey(rand.Reader, bits)
}

// ParseRSAPrivateKeyPEM parses a PKCS#1 or PKCS#8 PEM-encoded RSA private key.
func ParseRSAPrivateKeyPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("powersync: invalid PEM block for RSA private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("powersync: parse RSA private key: %w", err)
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("powersync: PEM key is not an RSA private key")
	}
	return rsaKey, nil
}

// ParseRSAPublicKeyPEM parses a PKIX or PKCS#1 PEM-encoded RSA public key.
func ParseRSAPublicKeyPEM(pemBytes []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("powersync: invalid PEM block for RSA public key")
	}
	if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return key, nil
	}
	anyKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("powersync: parse RSA public key: %w", err)
	}
	rsaKey, ok := anyKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("powersync: PEM key is not an RSA public key")
	}
	return rsaKey, nil
}

// AddPublicKey registers an additional RSA public key (e.g. previous active
// key during rotation) so it is served in PublicJWKS() and accepted by Verify().
func (s *RS256Signer) AddPublicKey(kid string, pub *rsa.PublicKey) error {
	return s.AddPublicKeyWithExpiry(kid, pub, time.Time{})
}

// AddPublicKeyWithExpiry registers an additional RSA public key that stops
// being published in PublicJWKS() and accepted by Verify() at or after expiresAt.
func (s *RS256Signer) AddPublicKeyWithExpiry(kid string, pub *rsa.PublicKey, expiresAt time.Time) error {
	kid = strings.TrimSpace(kid)
	if kid == "" || pub == nil {
		return ErrNoSigningKey
	}
	var exp time.Time
	if !expiresAt.IsZero() {
		exp = expiresAt.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.pubKeys[kid]; !exists {
		s.order = append(s.order, kid)
	}
	s.pubKeys[kid] = rsaVerificationKey{pub: pub, expiresAt: exp}
	return nil
}

func (s *RS256Signer) Algorithm() string { return AlgRS256 }
func (s *RS256Signer) KeyID() string     { return s.cfg.KeyID }

// PublicJWKS returns the RFC 7517 JWKS containing all active and unexpired
// rotation RSA public keys in deterministic insertion order.
func (s *RS256Signer) PublicJWKS() JWKS {
	now := s.cfg.Now().UTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := make([]JWK, 0, len(s.order))
	for _, kid := range s.order {
		entry := s.pubKeys[kid]
		if entry.pub == nil {
			continue
		}
		if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			continue
		}
		keys = append(keys, rsaPublicKeyToJWK(kid, entry.pub))
	}
	return JWKS{Keys: keys}
}

// Mint signs an RS256 JWT for subject.
func (s *RS256Signer) Mint(subject string, opts ...MintOption) (TokenReply, error) {
	signingInput, reply, err := buildSigningInput(AlgRS256, s.cfg, subject, opts...)
	if err != nil {
		return TokenReply{}, err
	}
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.priv, crypto.SHA256, digest[:])
	if err != nil {
		return TokenReply{}, fmt.Errorf("powersync: rs256 sign: %w", err)
	}
	reply.Token = signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return reply, nil
}

// Verify parses and validates an RS256 JWT signed by any registered key.
func (s *RS256Signer) Verify(token string) (*Claims, error) {
	header, signingInput, payloadBytes, sigBytes, err := splitJWT(token)
	if err != nil {
		return nil, err
	}
	if header.Alg != AlgRS256 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrInvalidAlgorithm, header.Alg, AlgRS256)
	}
	pub, err := s.resolvePublicKey(header.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, ErrInvalidSignature
	}
	return parseAndValidateClaims(payloadBytes, s.cfg)
}

func (s *RS256Signer) resolvePublicKey(kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return &s.priv.PublicKey, nil
	}
	s.mu.RLock()
	entry, ok := s.pubKeys[kid]
	s.mu.RUnlock()
	if !ok || entry.pub == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, kid)
	}
	if !entry.expiresAt.IsZero() && !s.cfg.Now().UTC().Before(entry.expiresAt) {
		return nil, fmt.Errorf("%w (%w: %q)", ErrKeyExpired, ErrUnknownKeyID, kid)
	}
	return entry.pub, nil
}

// JWKSHandler returns an http.Handler serving /.well-known/jwks.json for
// PowerSync Service's jwks_uri configuration. Only public asymmetric keys are
// ever serialized; symmetric HS256 signers safely emit {"keys":[]}.
func JWKSHandler(signer Signer, cacheControl ...string) http.Handler {
	cc := DefaultJWKSCacheControl
	if len(cacheControl) > 0 && strings.TrimSpace(cacheControl[0]) != "" {
		cc = strings.TrimSpace(cacheControl[0])
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
			return
		}
		var set JWKS
		if signer != nil {
			set = signer.PublicJWKS()
		}
		if set.Keys == nil {
			set.Keys = []JWK{}
		}
		body, err := json.Marshal(set)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "jwks_encode_failed", "failed to encode jwks", nil)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", cc)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	})
}

func rsaPublicKeyToJWK(kid string, pub *rsa.PublicKey) JWK {
	eBytes := encodeBigEndianUint(uint64(pub.E))
	return JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: AlgRS256,
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

// ParseRSAPublicKeyFromJWK reconstructs an *rsa.PublicKey from a JWK entry.
func ParseRSAPublicKeyFromJWK(k JWK) (*rsa.PublicKey, error) {
	if k.Kty != "RSA" || k.N == "" || k.E == "" {
		return nil, errors.New("powersync: jwk is not a valid RSA key")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "="))
	if err != nil {
		return nil, fmt.Errorf("powersync: decode jwk n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.E, "="))
	if err != nil {
		return nil, fmt.Errorf("powersync: decode jwk e: %w", err)
	}
	if len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, errors.New("powersync: invalid jwk exponent length")
	}
	var eVal uint64
	for _, b := range eBytes {
		eVal = (eVal << 8) | uint64(b)
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(eVal),
	}, nil
}

func encodeBigEndianUint(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < len(buf)-1 && buf[i] == 0 {
		i++
	}
	return buf[i:]
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

var reservedJWTClaims = map[string]struct{}{
	"sub": {},
	"aud": {},
	"iss": {},
	"iat": {},
	"exp": {},
	"nbf": {},
	"jti": {},
}

func isReservedJWTClaim(k string) bool {
	trimmed := strings.TrimSpace(k)
	if trimmed == "" {
		return true
	}
	_, reserved := reservedJWTClaims[strings.ToLower(trimmed)]
	return reserved
}

func buildSigningInput(alg string, cfg SignerConfig, subject string, opts ...MintOption) (string, TokenReply, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", TokenReply{}, ErrEmptySubject
	}
	mo := mintOptions{
		ttl:      cfg.TTL,
		audience: append([]string(nil), cfg.Audience...),
		issuer:   cfg.Issuer,
		endpoint: cfg.Endpoint,
		now:      cfg.Now(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&mo)
		}
	}
	if mo.now.IsZero() {
		mo.now = time.Now()
	}
	iat := mo.now.UTC().Unix()
	exp := mo.now.UTC().Add(mo.ttl).Unix()

	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: alg,
		Typ: "JWT",
		Kid: cfg.KeyID,
	})
	if err != nil {
		return "", TokenReply{}, err
	}

	payload := make(map[string]any, 6+len(mo.parameters))
	for k, v := range mo.parameters {
		if !isReservedJWTClaim(k) {
			payload[k] = v
		}
	}
	payload["sub"] = subject
	payload["iat"] = iat
	payload["exp"] = exp
	if len(mo.audience) > 0 {
		payload["aud"] = Audience(mo.audience)
	}
	if mo.issuer != "" {
		payload["iss"] = mo.issuer
	}
	if mo.jti != "" {
		payload["jti"] = mo.jti
	}
	if !mo.notBefore.IsZero() {
		payload["nbf"] = mo.notBefore.UTC().Unix()
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", TokenReply{}, err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	return signingInput, TokenReply{
		ExpiresAt:       exp * 1000,
		ExpiresAtSecond: exp,
		Endpoint:        mo.endpoint,
	}, nil
}

func splitJWT(token string) (jwtHeader, string, []byte, []byte, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return jwtHeader{}, "", nil, nil, ErrInvalidToken
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, "", nil, nil, ErrInvalidToken
	}
	var header jwtHeader
	if err := json.Unmarshal(hdrBytes, &header); err != nil {
		return jwtHeader{}, "", nil, nil, ErrInvalidToken
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, "", nil, nil, ErrInvalidToken
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwtHeader{}, "", nil, nil, ErrInvalidToken
	}
	return header, parts[0] + "." + parts[1], payloadBytes, sigBytes, nil
}

func parseAndValidateClaims(payloadBytes []byte, cfg SignerConfig) (*Claims, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payloadBytes, &raw); err != nil {
		return nil, ErrInvalidToken
	}
	claims := &Claims{
		Parameters: make(map[string]any),
	}
	if subRaw, ok := raw["sub"]; ok {
		if err := json.Unmarshal(subRaw, &claims.Subject); err != nil {
			return nil, ErrInvalidToken
		}
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, ErrEmptySubject
	}
	if audRaw, ok := raw["aud"]; ok {
		if err := json.Unmarshal(audRaw, &claims.Audience); err != nil {
			return nil, ErrInvalidToken
		}
	}
	if issRaw, ok := raw["iss"]; ok {
		if err := json.Unmarshal(issRaw, &claims.Issuer); err != nil {
			return nil, ErrInvalidToken
		}
	}
	if jtiRaw, ok := raw["jti"]; ok {
		if err := json.Unmarshal(jtiRaw, &claims.ID); err != nil {
			return nil, ErrInvalidToken
		}
	}
	parseTime := func(key string) (time.Time, bool, error) {
		v, ok := raw[key]
		if !ok {
			return time.Time{}, false, nil
		}
		var sec float64
		if err := json.Unmarshal(v, &sec); err != nil {
			return time.Time{}, false, ErrInvalidToken
		}
		return time.Unix(int64(sec), 0).UTC(), true, nil
	}
	var hasExp bool
	var err error
	if claims.IssuedAt, _, err = parseTime("iat"); err != nil {
		return nil, err
	}
	if claims.NotBefore, _, err = parseTime("nbf"); err != nil {
		return nil, err
	}
	if claims.ExpiresAt, hasExp, err = parseTime("exp"); err != nil {
		return nil, err
	}

	now := cfg.Now().UTC()
	if hasExp && now.After(claims.ExpiresAt.Add(cfg.ClockSkew)) {
		return nil, ErrExpiredToken
	}
	if !claims.NotBefore.IsZero() && now.Add(cfg.ClockSkew).Before(claims.NotBefore) {
		return nil, ErrTokenNotYetValid
	}
	if len(cfg.Audience) > 0 {
		matched := false
		for _, want := range cfg.Audience {
			if claims.Audience.Contains(want) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, ErrInvalidAudience
		}
	}
	if cfg.Issuer != "" && claims.Issuer != cfg.Issuer {
		return nil, ErrInvalidIssuer
	}

	for k, v := range raw {
		if isReservedJWTClaim(k) {
			continue
		}
		var val any
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		if err := dec.Decode(&val); err != nil {
			return nil, ErrInvalidToken
		}
		claims.Parameters[k] = val
	}
	return claims, nil
}
