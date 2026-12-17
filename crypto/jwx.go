/*
 * Nuts node
 * Copyright (C) 2021 Nuts community
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package crypto

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/mr-tron/base58"
	"github.com/nuts-foundation/nuts-node/v6/audit"
	"github.com/nuts-foundation/nuts-node/v6/crypto/jwx"
	"github.com/nuts-foundation/nuts-node/v6/crypto/log"
	"github.com/nuts-foundation/nuts-node/v6/crypto/storage/spi"
)

// GenerateJWK a new in-memory key pair and returns it as JWK.
// It sets the alg field of the JWK.
func GenerateJWK() (jwk.Key, error) {
	keyPair, err := spi.GenerateKeyPair()
	if err != nil {
		return nil, nil
	}
	result, err := jwk.Import(keyPair)
	if err != nil {
		return nil, err
	}
	return result, result.Set(jwk.AlgorithmKey, jwa.ES256())
}

// SignJWT creates a JWT from the given claims and signs it with the given key.
func (client *Crypto) SignJWT(ctx context.Context, claims map[string]interface{}, headers map[string]interface{}, kid string) (string, error) {
	// copy headers so we don't change the input
	headersLocal := make(map[string]interface{})
	maps.Copy(headersLocal, headers)

	privateKey, kid, err := client.getPrivateKey(ctx, kid)
	if err != nil {
		return "", err
	}

	alg, err := signingAlg(privateKey.Public())
	if err != nil {
		return "", err
	}

	headersLocal["kid"] = kid
	return SignJWT(ctx, privateKey, alg, claims, headersLocal)
}

// SignJWS creates a signed JWS using the indicated key and map of headers and payload as bytes.
func (client *Crypto) SignJWS(ctx context.Context, payload []byte, headers map[string]interface{}, kid string, detached bool) (string, error) {
	privateKey, kid, err := client.getPrivateKey(ctx, kid)
	if err != nil {
		return "", err
	}

	headers["kid"] = kid
	return SignJWS(ctx, payload, headers, privateKey, detached)
}

// EncryptJWE encrypts a payload using the provided public key and key identifier.
func (client *Crypto) EncryptJWE(ctx context.Context, payload []byte, headers map[string]interface{}, publicKey interface{}) (string, error) {
	audit.Log(ctx, log.Logger(), audit.CryptoEncryptJWEEvent).Info("Encrypting a JWE")
	return EncryptJWE(payload, headers, publicKey)
}

// DecryptJWE decrypts a message using the associated private key from the kid header.
func (client *Crypto) DecryptJWE(ctx context.Context, message string) (body []byte, headers map[string]interface{}, err error) {
	msg, err := jwe.Parse([]byte(message))
	if err != nil {
		return nil, nil, err
	}

	protectedHeaders := msg.ProtectedHeaders()
	kid, _ := protectedHeaders.KeyID()
	if len(kid) == 0 {
		return nil, nil, errors.New("kid header not found")
	}
	privateKey, kid, err := client.getPrivateKey(ctx, kid)
	if err != nil {
		return nil, nil, err
	}

	audit.Log(ctx, log.Logger(), audit.CryptoDecryptJWEEvent).Infof("Decrypting a JWE with kid: %s", kid)

	keyJWK, err := jwk.Import(privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("keys stored in '%s' do not support JWE decryption", client.backend.Name())
	}
	alg, _ := protectedHeaders.Algorithm()
	body, err = jwe.Decrypt([]byte(message), jwe.WithKey(alg, keyJWK))
	if err != nil {
		return nil, nil, err
	}
	headers = headersAsMap(protectedHeaders)
	return body, headers, err
}

// SignJWT signs claims with the signer and returns the compacted token. The headers param can be used to add additional headers
func SignJWT(ctx context.Context, key crypto.Signer, alg jwa.SignatureAlgorithm, claims map[string]interface{}, headers map[string]interface{}) (token string, err error) {
	audit.Log(ctx, log.Logger(), audit.CryptoSignJWTEvent).Infof("Signing a JWT with key: %s (issuer: %s, subject: %s)", headers["kid"], claims["iss"], claims["sub"])

	var sig []byte
	t := jwt.New()

	for k, v := range claims {
		if err := t.Set(k, v); err != nil {
			return "", err
		}
	}
	hdr, err := convertHeaders(headers)
	if err != nil {
		return "", fmt.Errorf("invalid JWT headers: %w", err)
	}

	sig, err = jwt.Sign(t, jwt.WithKey(alg, key, jws.WithProtectedHeaders(hdr)))
	token = string(sig)

	return
}

// JWTKidAlg parses a JWT, does not validate it and returns the 'kid' and 'alg' headers
func JWTKidAlg(tokenString string) (string, jwa.SignatureAlgorithm, error) {
	j, err := jws.ParseString(tokenString)
	if err != nil {
		return "", jwa.SignatureAlgorithm{}, err
	}

	if len(j.Signatures()) != 1 {
		return "", jwa.SignatureAlgorithm{}, errors.New("incorrect number of signatures in JWT")
	}

	sig := j.Signatures()[0]
	hdrs := sig.ProtectedHeaders()
	kid, _ := hdrs.KeyID()
	alg, _ := hdrs.Algorithm()
	return kid, alg, nil
}

// PublicKeyFunc defines a function that resolves a public key based on a kid
type PublicKeyFunc func(kid string) (crypto.PublicKey, error)

// ParseJWT parses a token, validates and verifies it.
// When profile is non-nil, it applies the profile's validation rules (typ header, required claims,
// max validity, and custom validators) after signature verification.
// When at is non-nil, validation uses that time instead of time.Now() (for historical verification
// of e.g. VC/VP signatures).
func ParseJWT(tokenString string, f PublicKeyFunc, profile *JWTProfile, at *time.Time) (jwt.Token, error) {
	var headers map[string]interface{}
	if profile != nil {
		var err error
		headers, err = ExtractProtectedHeaders(tokenString)
		if err != nil {
			return nil, fmt.Errorf("invalid JWT headers: %w", err)
		}
		// Check typ header early, before expensive signature verification
		if profile.Typ != "" {
			typ, _ := headers["typ"].(string)
			if typ != profile.Typ {
				return nil, fmt.Errorf("invalid JWT typ header (expected '%s', got '%s')", profile.Typ, typ)
			}
		}
	}

	kid, alg, err := JWTKidAlg(tokenString)
	if err != nil {
		return nil, err
	}

	key, err := f(kid)
	if err != nil {
		return nil, err
	}

	if !jwx.IsAlgorithmSupported(alg) {
		return nil, fmt.Errorf("token signing algorithm is not supported: %s", alg)
	}

	// Build validate options from profile.
	// ValidateOption implements ParseOption in jwx, so jwt.ParseString applies them during its
	// internal validation pass alongside the default exp/nbf/iat checks.
	// RequiredClaims are intentionally not added here: WithMaxDelta already auto-requires its
	// time claims, and the post-parse loop below catches both missing and empty values.
	var options []jwt.ParseOption
	if profile != nil && profile.MaxValidity > 0 {
		options = append(options, jwt.WithMaxDelta(profile.MaxValidity, jwt.ExpirationKey, jwt.IssuedAtKey))
	}
	// Apply clock skew: profile override if set, otherwise DefaultJWTClockSkew.
	skew := DefaultJWTClockSkew
	if profile != nil && profile.ClockSkew > 0 {
		skew = profile.ClockSkew
	}
	options = append(options, jwt.WithAcceptableSkew(skew))
	// Historical verification: fix the clock to `at` if provided (e.g., verifying a VC at the
	// time it was issued). When nil, jwx defaults to time.Now().
	if at != nil {
		fixedTime := *at
		options = append(options, jwt.WithClock(jwt.ClockFunc(func() time.Time { return fixedTime })))
	}

	options = append(options, jwt.WithKey(alg, key))
	options = append(options, jwt.WithVerify(true))

	token, err := jwt.ParseString(tokenString, options...)
	if err != nil {
		return nil, err
	}

	if profile == nil {
		return token, nil
	}

	// Check required claims are present and non-empty.
	// Mirrors the jwx error format ("<claim>" not satisfied: ...) so callers see one consistent style.
	for _, claim := range profile.RequiredClaims {
		var val interface{}
		if err := token.Get(claim, &val); err != nil {
			return nil, fmt.Errorf(`%q not satisfied: required claim not found`, claim)
		}
		if s, isStr := val.(string); isStr && s == "" {
			return nil, fmt.Errorf(`%q not satisfied: required claim is empty`, claim)
		}
	}

	// Run custom validators
	for _, v := range profile.Validators {
		if err := v(token, headers); err != nil {
			return nil, err
		}
	}

	return token, nil
}

// ParseJWS parses a JWS byte array object, validates and verifies it.
// This method returns the value of the payload as byte array, or an error if
// the parsing fails at any level.
func ParseJWS(token []byte, f PublicKeyFunc) (payload []byte, err error) {
	message, err := jws.Parse(token)
	if err != nil {
		return nil, err
	}
	headers, body, _, err := jws.SplitCompact(token)
	if err != nil {
		return nil, err
	}
	signatures := message.Signatures()
	for i := range signatures {
		signature := signatures[i]
		// Get and check the algorithm
		alg, _ := signature.ProtectedHeaders().Algorithm()
		if !jwx.IsAlgorithmSupported(alg) {
			return nil, fmt.Errorf("token signing algorithm is not supported: %s", alg)
		}
		// Get the key id, and get the associated key
		kid, _ := signature.ProtectedHeaders().KeyID()
		key, err := f(kid)
		if err != nil {
			return nil, err
		}
		// This seems an awkward way of appending 3 arrays.
		var payload []byte
		parts := [][]byte{headers, []byte("."), body}
		for _, part := range parts {
			payload = append(payload, part...)
		}
		verifier, err := jws.VerifierFor(alg)
		if err != nil {
			return nil, err
		}
		if err = verifier.Verify(key, payload, signature.Signature()); err != nil {
			return nil, err
		}
	}

	body = message.Payload()
	return body, nil
}

func SignJWS(ctx context.Context, payload []byte, protectedHeaders map[string]interface{}, privateKey crypto.Signer, detachedPayload bool) (string, error) {
	audit.Log(ctx, log.Logger(), audit.CryptoSignJWSEvent).Infof("Signing a JWS with key: %s", protectedHeaders["kid"])
	headers := jws.NewHeaders()
	for key, value := range protectedHeaders {
		if err := headers.Set(key, value); err != nil {
			return "", fmt.Errorf("unable to set header %s: %w", key, err)
		}
	}
	if headerJWK, ok := headers.JWK(); ok {
		// 'kid' has been logged, use 'jwk' to sign
		_ = headers.Remove(jwk.KeyIDKey)

		// The JWX library is fine with creating a JWK for a private key (including the private exponents), so
		// we want to make sure the `jwk` header (if present) does not (accidentally) contain a private key.
		// That would lead to the node leaking its private key material in the resulting JWS which would be very, very bad.
		var jwkAsPrivateKey crypto.Signer
		if err := jwk.Export(headerJWK, &jwkAsPrivateKey); err == nil {
			// `err != nil` is good in this case, because that means the key is not assignable to crypto.Signer,
			// which is the interface implemented by all private key types.
			return "", errors.New("refusing to sign JWS with private key in JWK header")
		}
	}

	var (
		data []byte
		err  error
	)
	alg, err := SignatureAlgorithm(privateKey.Public())
	if err != nil {
		return "", err
	}

	if detachedPayload {
		// Sign JWS with detached payload
		data, err = jws.Sign(nil, jws.WithKey(alg, privateKey, jws.WithProtectedHeaders(headers)), jws.WithDetachedPayload(payload))
	} else {
		// Sign normal JWS
		data, err = jws.Sign(payload, jws.WithKey(alg, privateKey, jws.WithProtectedHeaders(headers)))
	}
	if err != nil {
		return "", fmt.Errorf("unable to sign JWS %w", err)
	}
	return string(data), nil
}

func EncryptJWE(payload []byte, protectedHeaders map[string]interface{}, publicKey interface{}) (message string, err error) {
	if publicKey == nil {
		return "", errors.New("no publicKey provided")
	}
	headersJSON, err := json.Marshal(protectedHeaders)
	if err != nil {
		return "", err
	}
	headers := jwe.NewHeaders()
	err = json.Unmarshal(headersJSON, headers)
	if err != nil {
		return "", err
	}
	// Figure out the KeyEncryptionAlgorithm, give prevalence to the headers
	var alg jwa.KeyEncryptionAlgorithm
	if hdrAlg, ok := headers.Algorithm(); ok && len(hdrAlg.String()) > 0 {
		alg = hdrAlg
	} else {
		alg, err = encryptionAlgorithm(publicKey)
		if err != nil {
			return "", err
		}
	}

	// Figure out the KeyEncryptionAlgorithm, give prevalence to the headers
	enc := jwx.DefaultContentEncryptionAlgorithm
	if hdrEnc, ok := headers.ContentEncryption(); ok && len(hdrEnc.String()) > 0 {
		enc = hdrEnc
	}
	compression, _ := headers.Compression()
	options := []jwe.EncryptOption{
		jwe.WithProtectedHeaders(headers),
		jwe.WithContentEncryption(enc),
		jwe.WithKey(alg, publicKey),
		jwe.WithCompress(compression), // "" means no compression
	}

	encoded, err := jwe.Encrypt(payload, options...)
	return string(encoded), err
}

// ExtractProtectedHeaders extracts the protected headers from a JWT string.
// The function takes a JWT string as input and returns a map of the protected headers.
// Note that:
//   - This method ignores any parsing errors and returns an empty map instead of an error.
func ExtractProtectedHeaders(jwt string) (map[string]interface{}, error) {
	headers := make(map[string]interface{})
	if jwt != "" {
		message, _ := jws.ParseString(jwt)
		if message != nil {
			if len(message.Signatures()) != 1 {
				return nil, ErrorInvalidNumberOfSignatures
			}
			headers = headersAsMap(message.Signatures()[0].ProtectedHeaders())
		}
	}
	return headers, nil
}

// headersAsMap converts jws or jwe protected headers to a map of their members, keyed by JSON
// member name.
//
// Unlike jwx.ClaimsAsMap it iterates the members with Get, preserving the concrete Go types of
// rich members such as the x5c certificate chain (a JSON round-trip would flatten those). It
// replaces jwx v2's Headers.AsMap: a null-valued member is stored as nil rather than causing an
// error, because v3's per-field Get fails on a null value and would otherwise reject an
// otherwise-valid header set.
func headersAsMap(headers interface {
	Keys() []string
	Get(string, any) error
}) map[string]interface{} {
	result := make(map[string]interface{})
	for _, k := range headers.Keys() {
		var v interface{}
		if err := headers.Get(k, &v); err != nil {
			// k comes from Keys() so the member exists, and the destination is interface{},
			// which accepts any non-nil value; the only failure mode is a null-valued member.
			// Represent it as nil, matching v2's Headers.AsMap.
			result[k] = nil
			continue
		}
		result[k] = v
	}
	return result
}

func (client *Crypto) getPrivateKey(ctx context.Context, kid string) (crypto.Signer, string, error) {
	cache := keyCacheFromContext(ctx)
	if key := cache.get(kid); key != nil {
		return key, kid, nil
	}
	keyRef, err := client.findKeyReferenceByKid(ctx, kid)
	if err != nil {
		return nil, "", err
	}
	privateKey, err := client.backend.GetPrivateKey(ctx, keyRef.KeyName, keyRef.Version)
	if err != nil {
		if errors.Is(err, spi.ErrNotFound) {
			return nil, "", ErrPrivateKeyNotFound
		}
		return nil, "", err
	}
	cache.put(kid, privateKey)
	return privateKey, kid, nil
}

func convertHeaders(headers map[string]interface{}) (jws.Headers, error) {
	hdr := jws.NewHeaders()

	for k, v := range headers {
		if err := hdr.Set(k, v); err != nil {
			return nil, err
		}
	}
	return hdr, nil
}

func signingAlg(key crypto.PublicKey) (jwa.SignatureAlgorithm, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return jwa.PS256(), nil
	case *ecdsa.PublicKey:
		return ecAlgUsingPublicKey(*k)
	case ed25519.PublicKey:
		return jwa.EdDSA(), nil
	default:
		return jwa.SignatureAlgorithm{}, fmt.Errorf(`could not determine signature algorithm for key type '%T'`, key)
	}
}

func ecAlgUsingPublicKey(key ecdsa.PublicKey) (alg jwa.SignatureAlgorithm, err error) {
	switch key.Params().BitSize {
	case 256:
		alg = jwa.ES256()
	case 384:
		alg = jwa.ES384()
	case 521:
		alg = jwa.ES512()
	default:
		err = jwx.ErrUnsupportedSigningKey
	}
	return
}

// SignatureAlgorithm determines the jwa.SigningAlgorithm for ec/rsa/ed25519 keys.
func SignatureAlgorithm(key crypto.PublicKey) (jwa.SignatureAlgorithm, error) {
	if key == nil {
		return jwa.SignatureAlgorithm{}, errors.New("no key provided")
	}

	var ptr interface{}
	switch v := key.(type) {
	case rsa.PrivateKey:
		ptr = &v
	case rsa.PublicKey:
		ptr = &v
	case ecdsa.PrivateKey:
		ptr = &v
	case ecdsa.PublicKey:
		ptr = &v
	default:
		ptr = v
	}

	switch k := ptr.(type) {
	case *rsa.PrivateKey:
		return jwa.PS256(), nil
	case *rsa.PublicKey:
		return jwa.PS256(), nil
	case *ecdsa.PrivateKey:
		return ecAlgUsingPublicKey(k.PublicKey)
	case *ecdsa.PublicKey:
		return ecAlgUsingPublicKey(*k)
	case ed25519.PrivateKey:
		return jwa.EdDSA(), nil
	case ed25519.PublicKey:
		return jwa.EdDSA(), nil
	default:
		return jwa.SignatureAlgorithm{}, fmt.Errorf(`could not determine signature algorithm for key type '%T'`, key)
	}
}

func encryptionAlgorithm(key crypto.PublicKey) (jwa.KeyEncryptionAlgorithm, error) {

	switch key.(type) {
	case *rsa.PublicKey:
		return jwx.DefaultRsaEncryptionAlgorithm, nil
	case *ecdsa.PublicKey:
		return jwx.DefaultEcEncryptionAlgorithm, nil
	default:
		return jwa.KeyEncryptionAlgorithm{}, fmt.Errorf("could not determine encryption algorithm for key type '%T'", key)
	}
}

// Thumbprint generates a Nuts compatible thumbprint: Base58(SHA256(rfc7638-json))
func Thumbprint(key jwk.Key) (string, error) {
	if key == nil {
		panic("Thumbprint(): key is nil")
	}
	pkHash, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base58.EncodeAlphabet(pkHash[:], base58.BTCAlphabet), nil
}
