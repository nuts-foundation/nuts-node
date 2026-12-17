/*
 * Copyright (C) 2026 Nuts community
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
 *
 */

package verifier

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/crypto/storage/spi"
	"github.com/nuts-foundation/nuts-node/v6/jsonld"
	"github.com/nuts-foundation/nuts-node/v6/vdr/resolver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_digestCache(t *testing.T) {
	key := func(i byte) digestCacheKey { return digestCacheKey{i} }
	t.Run("nil caches nothing", func(t *testing.T) {
		var cache *digestCache
		cache.put(key(1), []byte{1})
		_, ok := cache.get(key(1))
		assert.False(t, ok)
	})
	t.Run("is bounded and keeps entries that are in use", func(t *testing.T) {
		cache := newDigestCache(2)
		for i := byte(0); i < 100; i++ {
			cache.put(key(i), []byte{i})
			actual, ok := cache.get(key(0))
			require.True(t, ok)
			assert.Equal(t, []byte{0}, actual)
			assert.LessOrEqual(t, len(cache.current)+len(cache.previous), 4)
		}
		_, ok := cache.get(key(1))
		assert.False(t, ok)
	})
}

func TestSignatureVerifier_credentialDigests(t *testing.T) {
	credential := testCredential(t)
	signingKey := new(ecdsa.PublicKey)
	pke := spi.PublicKeyEntry{}
	pkeJSON, err := os.ReadFile("../test/public.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(pkeJSON, &pke))
	require.NoError(t, jwk.Export(pke.JWK(), signingKey))
	setup := func(t *testing.T, keys ...crypto.PublicKey) *signatureVerifier {
		keyResolver := resolver.NewMockKeyResolver(gomock.NewController(t))
		for _, key := range keys {
			// key must be resolved for every verification, also when the digest is cached
			keyResolver.EXPECT().ResolveKeyByID(gomock.Any(), gomock.Any(), resolver.NutsSigningKeyType).Return(key, nil)
		}
		return &signatureVerifier{keyResolver: keyResolver, jsonldManager: jsonld.NewTestJSONLDManager(t), credentialDigests: newDigestCache(10)}
	}
	t.Run("repeated verification", func(t *testing.T) {
		sv := setup(t, signingKey, signingKey)

		assert.NoError(t, sv.VerifySignature(credential, nil))
		assert.Len(t, sv.credentialDigests.current, 1)
		assert.NoError(t, sv.VerifySignature(credential, nil))
		assert.Len(t, sv.credentialDigests.current, 1)
	})
	t.Run("signature is checked when digest is cached", func(t *testing.T) {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		sv := setup(t, signingKey, otherKey.Public())

		require.NoError(t, sv.VerifySignature(credential, nil))
		assert.ErrorContains(t, sv.VerifySignature(credential, nil), "invalid proof signature")
	})
	t.Run("altered credential does not use cached digest, and isn't cached", func(t *testing.T) {
		sv := setup(t, signingKey, signingKey)
		data, err := json.Marshal(credential)
		require.NoError(t, err)
		asMap := map[string]any{}
		require.NoError(t, json.Unmarshal(data, &asMap))
		asMap["issuanceDate"] = "2020-01-01T00:00:00Z"
		data, err = json.Marshal(asMap)
		require.NoError(t, err)
		altered := vc.VerifiableCredential{}
		require.NoError(t, json.Unmarshal(data, &altered))

		require.NoError(t, sv.VerifySignature(credential, nil))
		assert.ErrorContains(t, sv.VerifySignature(altered, nil), "invalid proof signature")
		assert.Len(t, sv.credentialDigests.current, 1)
	})
}
