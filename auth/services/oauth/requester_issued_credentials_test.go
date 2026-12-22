/*
 * Nuts node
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
 */

package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/jwt"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/audit"
	"github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/crypto/util"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
	vcrTypes "github.com/nuts-foundation/nuts-node/v5/vcr/types"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestService_validateAuthorizationCredentials_requesterIssued(t *testing.T) {
	const thirdPartyDID = "did:nuts:CuE3qeFGGLhEAS3gKzhMCeqd1dGa9at5JCbmCfyMU2Ep"
	requester := requesterDID.String()
	authorizer := authorizerDID.String()
	listed := []string{"OtherCredential", "ExampleCredential"}

	subject := func(id string) map[string]interface{} {
		return map[string]interface{}{"id": id}
	}
	cred := func(issuer string, credentialSubject interface{}, types ...interface{}) map[string]interface{} {
		return map[string]interface{}{
			"id":                issuer + "#1",
			"type":              types,
			"issuer":            issuer,
			"credentialSubject": credentialSubject,
		}
	}
	contextWith := func(t *testing.T, creds ...interface{}) *validationContext {
		tokenCtx := validContext()
		require.NoError(t, tokenCtx.jwtBearerToken.Set(vcClaim, creds))
		signToken(tokenCtx)
		return tokenCtx
	}
	mismatch := func(subjectID string, issuer string) string {
		return "invalid jwt.vcs: credentialSubject.ID " + subjectID + " of credential with ID: " + issuer + "#1 does not match jwt.iss: " + requester
	}

	// An empty expectedErr means that the credential is accepted.
	testCases := []struct {
		name        string
		listed      []string
		cred        map[string]interface{}
		expectedErr string
	}{
		{
			name:        "issued by requester to authorizer, no types listed",
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "issued by requester to authorizer, only another type listed",
			listed:      []string{"OtherCredential"},
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:   "issued by requester to authorizer, listed",
			listed: listed,
			cred:   cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential"),
		},
		{
			name:   "issued by requester to authorizer, listed, specific type first",
			listed: listed,
			cred:   cred(requester, subject(authorizer), "ExampleCredential", "VerifiableCredential"),
		},
		{
			name: "requester is subject, issued by third party, not listed",
			cred: cred(thirdPartyDID, subject(requester), "VerifiableCredential", "ExampleCredential"),
		},
		{
			name:   "requester is subject, issued by third party, listed",
			listed: listed,
			cred:   cred(thirdPartyDID, subject(requester), "VerifiableCredential", "ExampleCredential"),
		},
		{
			name:   "requester is subject, issued by requester, listed",
			listed: listed,
			cred:   cred(requester, subject(requester), "VerifiableCredential", "ExampleCredential"),
		},
		{
			name:        "issued by third party to authorizer, listed",
			listed:      listed,
			cred:        cred(thirdPartyDID, subject(authorizer), "VerifiableCredential", "ExampleCredential"),
			expectedErr: mismatch(authorizer, thirdPartyDID),
		},
		{
			name:        "issued by requester to third party, listed",
			listed:      listed,
			cred:        cred(requester, subject(thirdPartyDID), "VerifiableCredential", "ExampleCredential"),
			expectedErr: mismatch(thirdPartyDID, requester),
		},
		{
			name:        "issued by authorizer to itself, listed",
			listed:      listed,
			cred:        cred(authorizer, subject(authorizer), "VerifiableCredential", "ExampleCredential"),
			expectedErr: mismatch(authorizer, authorizer),
		},
		{
			name:        "listed type followed by another type",
			listed:      listed,
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential", "UnlistedCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "listed type preceded by another type",
			listed:      listed,
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "UnlistedCredential", "ExampleCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "two listed types",
			listed:      listed,
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential", "OtherCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "no specific type",
			listed:      listed,
			cred:        cred(requester, subject(authorizer), "VerifiableCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "different case",
			listed:      listed,
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "examplecredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "type written as full IRI",
			listed:      listed,
			cred:        cred(requester, subject(authorizer), "VerifiableCredential", "http://example.org/ExampleCredential"),
			expectedErr: mismatch(authorizer, requester),
		},
		{
			name:        "multiple credentialSubjects",
			listed:      listed,
			cred:        cred(requester, []interface{}{subject(authorizer), subject(authorizer)}, "VerifiableCredential", "ExampleCredential"),
			expectedErr: "invalid jwt.vcs: credential with ID: " + requester + "#1 must have exactly one credentialSubject",
		},
		{
			name:        "credentialSubject without ID",
			listed:      listed,
			cred:        cred(requester, map[string]interface{}{"name": "test"}, "VerifiableCredential", "ExampleCredential"),
			expectedErr: "invalid jwt.vcs: credential with ID: " + requester + "#1: unable to get subject DID from VC: credentialSubject without ID",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.requesterIssuedCredentials = tc.listed
			tokenCtx := contextWith(t, tc.cred)
			ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

			err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

			if tc.expectedErr != "" {
				assert.EqualError(t, err, tc.expectedErr)
				assert.Empty(t, tokenCtx.credentialIDs)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{tc.cred["id"].(string)}, tokenCtx.credentialIDs)
		})
	}

	t.Run("listed credential is verified like any other credential", func(t *testing.T) {
		ctx := createContext(t)
		ctx.oauthService.requesterIssuedCredentials = listed
		listedCred := cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential")
		otherCred := cred(thirdPartyDID, subject(requester), "VerifiableCredential", "UnlistedCredential")
		tokenCtx := contextWith(t, otherCred, listedCred)
		iat := tokenCtx.jwtBearerToken.IssuedAt()
		var verified []string
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, &iat).DoAndReturn(func(cred vc.VerifiableCredential, _ bool, _ bool, _ *time.Time) error {
			verified = append(verified, cred.ID.String())
			return nil
		}).Times(2)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		require.NoError(t, err)
		expectedIDs := []string{thirdPartyDID + "#1", requester + "#1"}
		assert.Equal(t, expectedIDs, verified)
		assert.Equal(t, expectedIDs, tokenCtx.credentialIDs)
	})

	t.Run("listed credential fails verification", func(t *testing.T) {
		ctx := createContext(t)
		ctx.oauthService.requesterIssuedCredentials = listed
		tokenCtx := contextWith(t, cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential"))
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(errors.New("invalid signature"))

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: invalid signature")
		assert.Empty(t, tokenCtx.credentialIDs)
	})

	t.Run("listed credential without ID", func(t *testing.T) {
		ctx := createContext(t)
		ctx.oauthService.requesterIssuedCredentials = listed
		listedCred := cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential")
		delete(listedCred, "id")
		tokenCtx := contextWith(t, listedCred)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: credential without ID")
	})

	t.Run("listed credential with ID that does not start with its issuer", func(t *testing.T) {
		ctx := createContext(t)
		ctx.oauthService.requesterIssuedCredentials = listed
		listedCred := cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential")
		listedCred["id"] = thirdPartyDID + "#1"
		tokenCtx := contextWith(t, listedCred)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: ID of credential with ID: "+thirdPartyDID+"#1 must start with its issuer: "+requester)
		assert.Empty(t, tokenCtx.credentialIDs)
	})

	t.Run("one refused credential refuses the request", func(t *testing.T) {
		ctx := createContext(t)
		ctx.oauthService.requesterIssuedCredentials = listed
		tokenCtx := contextWith(t,
			cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential"),
			cred(requester, subject(authorizer), "VerifiableCredential", "UnlistedCredential"),
			cred(requester, subject(requester), "VerifiableCredential", "ExampleCredential"),
		)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).AnyTimes()

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, mismatch(authorizer, requester))
		assert.Empty(t, tokenCtx.credentialIDs)
	})

	t.Run("NutsAuthorizationCredential", func(t *testing.T) {
		// Configure() refuses NutsAuthorizationCredential in the list. It is listed here to show that the list isn't used for this type.
		withAuthorizationCredential := append([]string{credential.NutsAuthorizationCredentialType}, listed...)

		t.Run("issued by authorizer to requester", func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.requesterIssuedCredentials = withAuthorizationCredential
			tokenCtx := contextWith(t, cred(authorizer, subject(requester), "VerifiableCredential", "NutsAuthorizationCredential"))
			ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

			err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

			require.NoError(t, err)
			assert.Equal(t, []string{authorizer + "#1"}, tokenCtx.credentialIDs)
		})
		t.Run("issued by requester to authorizer", func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.requesterIssuedCredentials = withAuthorizationCredential
			tokenCtx := contextWith(t, cred(requester, subject(authorizer), "VerifiableCredential", "NutsAuthorizationCredential"))
			ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

			err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

			assert.EqualError(t, err, "issuer "+requester+" of authorization credential with ID: "+requester+"#1 does not match jwt.sub: "+authorizer)
			assert.Empty(t, tokenCtx.credentialIDs)
		})
		t.Run("issued by authorizer to itself", func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.requesterIssuedCredentials = withAuthorizationCredential
			tokenCtx := contextWith(t, cred(authorizer, subject(authorizer), "VerifiableCredential", "NutsAuthorizationCredential"))
			ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

			err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

			assert.EqualError(t, err, "credentialSubject.ID "+authorizer+" of authorization credential with ID: "+authorizer+"#1 does not match jwt.iss: "+requester)
			assert.Empty(t, tokenCtx.credentialIDs)
		})
		t.Run("together with a listed type", func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.requesterIssuedCredentials = withAuthorizationCredential
			tokenCtx := contextWith(t, cred(requester, subject(authorizer), "VerifiableCredential", "ExampleCredential", "NutsAuthorizationCredential"))
			ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

			err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

			assert.EqualError(t, err, "issuer "+requester+" of authorization credential with ID: "+requester+"#1 does not match jwt.sub: "+authorizer)
			assert.Empty(t, tokenCtx.credentialIDs)
		})
	})
}

// TestService_requesterIssuedCredentials_roundtrip uses separate credential stores for the requester and the authorizer, and real signatures.
func TestService_requesterIssuedCredentials_roundtrip(t *testing.T) {
	const credentialType = "HumanCredential"
	const testDataDir = "../selfsigned/test/"

	// Both nodes know the DID document of the requester, only the requester has its private key.
	documentBytes, err := os.ReadFile(testDataDir + "diddocument.json")
	require.NoError(t, err)
	var document did.Document
	require.NoError(t, json.Unmarshal(documentBytes, &document))
	privateKeyBytes, err := os.ReadFile(testDataDir + "private.pem")
	require.NoError(t, err)
	privateKey, err := util.PemToPrivateKey(privateKeyBytes)
	require.NoError(t, err)
	requesterKeyStorage := crypto.NewMemoryStorage()
	require.NoError(t, requesterKeyStorage.SavePrivateKey(context.Background(), document.VerificationMethod[0].ID.String(), privateKey))
	newNode := func(keyStore crypto.KeyStore) vcr.VCR {
		node := vcr.NewTestVCRContext(t, keyStore)
		tx := didstore.TestTransaction(document)
		tx.SigningTime = time.Now().Add(-24 * time.Hour)
		require.NoError(t, node.DIDStore.Add(document, tx))
		return node.VCR
	}
	requesterNode := newNode(crypto.NewTestCryptoInstance(requesterKeyStorage))
	authorizerNode := newNode(crypto.NewMemoryCryptoInstance())

	issued, err := requesterNode.Issuer().Issue(audit.TestContext(), vc.VerifiableCredential{
		Context: []ssi.URI{ssi.MustParseURI("http://example.org/credentials/V1")},
		Type:    []ssi.URI{ssi.MustParseURI(credentialType)},
		Issuer:  document.ID.URI(),
		CredentialSubject: []interface{}{map[string]interface{}{
			"id":    authorizerDID.String(),
			"human": map[string]interface{}{"eyeColour": "blue/grey", "hairColour": "fair"},
		}},
	}, false, false)
	require.NoError(t, err)
	require.NoError(t, authorizerNode.StoreCredential(*issued, nil))

	validate := func(t *testing.T, listed []string, cred vc.VerifiableCredential, issuedAt time.Time) (*validationContext, error) {
		credBytes, err := json.Marshal(cred)
		require.NoError(t, err)
		credMap := map[string]interface{}{}
		require.NoError(t, json.Unmarshal(credBytes, &credMap))
		tokenCtx := validContext()
		require.NoError(t, tokenCtx.jwtBearerToken.Set(jwt.IssuerKey, document.ID.String()))
		require.NoError(t, tokenCtx.jwtBearerToken.Set(jwt.IssuedAtKey, issuedAt))
		require.NoError(t, tokenCtx.jwtBearerToken.Set(vcClaim, []interface{}{credMap}))
		service := NewAuthorizationServer(nil, authorizerNode, authorizerNode.Verifier(), nil, nil, nil, nil, time.Minute, listed).(*authzServer)
		return tokenCtx, service.validateAuthorizationCredentials(tokenCtx)
	}

	t.Run("listed", func(t *testing.T) {
		tokenCtx, err := validate(t, []string{credentialType}, *issued, time.Now())

		require.NoError(t, err)
		assert.Equal(t, []string{issued.ID.String()}, tokenCtx.credentialIDs)
	})
	t.Run("not listed", func(t *testing.T) {
		tokenCtx, err := validate(t, nil, *issued, time.Now())

		assert.ErrorContains(t, err, "does not match jwt.iss")
		assert.Empty(t, tokenCtx.credentialIDs)
	})
	t.Run("listed, credential changed after signing", func(t *testing.T) {
		changed := *issued
		changed.CredentialSubject = []interface{}{map[string]interface{}{
			"id":    authorizerDID.String(),
			"human": map[string]interface{}{"eyeColour": "brown", "hairColour": "fair"},
		}}

		tokenCtx, err := validate(t, []string{credentialType}, changed, time.Now())

		assert.ErrorContains(t, err, "invalid jwt.vcs: ")
		assert.ErrorContains(t, err, "signature")
		assert.Empty(t, tokenCtx.credentialIDs)
	})
	t.Run("listed, credential not valid yet", func(t *testing.T) {
		tokenCtx, err := validate(t, []string{credentialType}, *issued, issued.IssuanceDate.Add(-time.Hour))

		assert.ErrorIs(t, err, vcrTypes.ErrCredentialNotValidAtTime)
		assert.Empty(t, tokenCtx.credentialIDs)
	})
	t.Run("accepting the credential doesn't make its issuer trusted", func(t *testing.T) {
		_, err := validate(t, []string{credentialType}, *issued, time.Now())
		require.NoError(t, err)

		_, err = authorizerNode.Resolve(*issued.ID, nil)
		assert.ErrorIs(t, err, vcrTypes.ErrUntrusted)

		require.NoError(t, authorizerNode.Trust(ssi.MustParseURI(credentialType), document.ID.URI()))
		resolved, err := authorizerNode.Resolve(*issued.ID, nil)
		require.NoError(t, err)
		assert.Equal(t, issued.ID, resolved.ID)
	})
}
