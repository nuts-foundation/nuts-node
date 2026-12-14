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

package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nuts-foundation/nuts-node/v6/audit"
	"github.com/nuts-foundation/nuts-node/v6/vdr/resolver"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/auth/contract"
	"github.com/nuts-foundation/nuts-node/v6/auth/services"
	"github.com/nuts-foundation/nuts-node/v6/crypto"
	"github.com/nuts-foundation/nuts-node/v6/didman"
	"github.com/nuts-foundation/nuts-node/v6/jsonld"
	"github.com/nuts-foundation/nuts-node/v6/vcr"
	"github.com/nuts-foundation/nuts-node/v6/vcr/test"
	vcrTypes "github.com/nuts-foundation/nuts-node/v6/vcr/types"
	verifier2 "github.com/nuts-foundation/nuts-node/v6/vcr/verifier"
	"github.com/nuts-foundation/nuts-node/v6/vdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

var requesterSigningKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
var authorizerSigningKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

var requesterDID = vdr.TestDIDB
var authorizerDID = vdr.TestDIDA
var authorizerDIDDocument = getAuthorizerDIDDocument()
var requesterSigningKeyID = getRequesterSigningKey()
var authorizerSigningKeyID = getAuthorizerSigningKey()

const expectedService = "unit-test"
const expectedAudience = "http://oauth"

func getRequesterSigningKey() string {
	return requesterDID.String() + "#signing-key"
}

func getAuthorizerSigningKey() string {
	return authorizerDID.String() + "#signing-key"
}

func getAuthorizerDIDDocument() *did.Document {
	id := authorizerDID
	serviceID := ssi.MustParseURI(id.String() + "#service-id")

	doc := did.Document{
		ID: id,
	}
	signingKeyID := did.DIDURL{DID: id}
	signingKeyID.Fragment = "signing-key"
	key, err := did.NewVerificationMethod(signingKeyID, ssi.JsonWebKey2020, id, authorizerSigningKey.Public())
	if err != nil {
		panic(err)
	}
	doc.AddAssertionMethod(key)
	doc.AddCapabilityInvocation(key)
	doc.Service = append(doc.Service, did.Service{
		ID:   serviceID,
		Type: "oauth",
	})
	doc.Service = append(doc.Service, did.Service{
		Type: "service",
		ServiceEndpoint: map[string]string{
			"oauth": fmt.Sprintf("%s?type=oauth", id.String()),
		},
	})
	return &doc
}

func TestAuth_CreateAccessToken(t *testing.T) {
	searchTerms := []vcr.SearchTerm{
		{IRIPath: jsonld.CredentialSubjectPath, Value: requesterDID.String()},
		{IRIPath: jsonld.OrganizationNamePath, Type: vcr.NotNil},
		{IRIPath: jsonld.OrganizationCityPath, Type: vcr.NotNil},
	}

	testCredential := vc.VerifiableCredential{}
	_ = json.Unmarshal([]byte(jsonld.TestOrganizationCredential), &testCredential)
	t.Run("invalid jwt", func(t *testing.T) {
		ctx := createContext(t)

		response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: "foo"})

		assert.Nil(t, response)
		require.NotNil(t, err.Description)
		assert.Contains(t, err.Description, "jwt bearer token validation failed")
	})

	t.Run("broken identity token", func(t *testing.T) {
		ctx := createContext(t)

		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential}, nil)
		ctx.contractNotary.EXPECT().VerifyVP(gomock.Any(), nil).Return(nil, errors.New("identity validation failed"))
		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)
		tokenCtx := validContext(t)
		signToken(tokenCtx)

		response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})

		assert.Nil(t, response)
		require.NotNil(t, err.Description)
		assert.Contains(t, err.Description, "identity validation failed")
	})

	t.Run("JWT validity too long", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)

		tokenCtx := validContext(t)
		// exp - iat must exceed max + DefaultJWTClockSkew (5s + 5s) to trip the guard.
		tokenCtx.jwtBearerToken.Set(jwt.ExpirationKey, time.Now().Add(20*time.Second))
		signToken(tokenCtx)

		response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})

		assert.Nil(t, response)
		require.NotNil(t, err.Description)
		assert.Contains(t, err.Description, "between exp and iat exceeds 5s")
	})

	t.Run("invalid identity token", func(t *testing.T) {
		ctx := createContext(t)

		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential}, nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)
		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)
		ctx.contractNotary.EXPECT().VerifyVP(gomock.Any(), nil).Return(services.TestVPVerificationResult{Val: contract.Invalid, FailureReason: "because of reasons"}, nil)

		tokenCtx := validContext(t)
		signToken(tokenCtx)

		response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})

		assert.Nil(t, response)
		require.NotNil(t, err.Description)
		assert.Contains(t, err.Description, "identity validation failed: because of reasons")
	})

	t.Run("error detail masking", func(t *testing.T) {
		setup := func(ctx *testContext) *testContext {
			ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil).AnyTimes()
			ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), gomock.Any()).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil).AnyTimes()
			ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential}, nil).AnyTimes()
			ctx.didResolver.EXPECT().Resolve(authorizerDID, gomock.Any()).Return(getAuthorizerDIDDocument(), nil, nil).AnyTimes()
			ctx.serviceResolver.EXPECT().GetCompoundServiceEndpoint(authorizerDID, expectedService, services.OAuthEndpointType, true).Return(expectedAudience, nil).AnyTimes()
			ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil).AnyTimes()
			ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).AnyTimes()
			ctx.contractNotary.EXPECT().VerifyVP(gomock.Any(), nil).Return(services.TestVPVerificationResult{
				Val:         contract.Valid,
				DAttributes: map[string]string{"name": "Henk de Vries"},
				CAttributes: map[string]string{"legal_entity": "CareBears", "legal_entity_city": "Caretown"},
			}, nil)
			return ctx
		}

		t.Run("return internal errors when secureMode=false", func(t *testing.T) {
			ctx := setup(createContext(t))
			ctx.oauthService.secureMode = false
			ctx.keyStore.EXPECT().SignJWT(ctx.audit, gomock.Any(), gomock.Any(), gomock.Any()).Return("", errors.New("signing error"))
			tokenCtx := validContext(t)
			signToken(tokenCtx)

			response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})

			assert.Nil(t, response)
			require.NotNil(t, err.Description)
			assert.Contains(t, err.Description, "could not build accessToken: signing error")
		})
		t.Run("mask internal errors when secureMode=true", func(t *testing.T) {
			ctx := setup(createContext(t))
			ctx.oauthService.secureMode = true
			ctx.keyStore.EXPECT().SignJWT(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return("", errors.New("signing error"))
			tokenCtx := validContext(t)
			signToken(tokenCtx)

			response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})

			assert.Nil(t, response)
			assert.Empty(t, err.Description)
			assert.Equal(t, "server_error", string(err.Code))
		})
	})

	t.Run("valid - without user identity", func(t *testing.T) {
		testCtx := createContext(t)

		testCtx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		testCtx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)
		testCtx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential}, nil)
		testCtx.didResolver.EXPECT().Resolve(authorizerDID, gomock.Any()).Return(getAuthorizerDIDDocument(), nil, nil).AnyTimes()
		testCtx.serviceResolver.EXPECT().GetCompoundServiceEndpoint(authorizerDID, expectedService, services.OAuthEndpointType, true).Return(expectedAudience, nil)
		testCtx.keyStore.EXPECT().Exists(testCtx.audit, authorizerSigningKeyID).Return(true, nil)
		testCtx.keyStore.EXPECT().SignJWT(gomock.Any(), gomock.Any(), gomock.Any(), authorizerSigningKeyID).Return("expectedAccessToken", nil)
		testCtx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

		ctx := validContext(t)
		ctx.jwtBearerToken.Remove(userIdentityClaim)
		signToken(ctx)

		response, err := testCtx.oauthService.CreateAccessToken(testCtx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: ctx.rawJwtBearerToken})

		require.Nil(t, err) // using NoError casts it to error, weirdly causing it to be non-nil
		assert.Equal(t, "expectedAccessToken", response.AccessToken)
	})

	t.Run("valid - all fields", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)
		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential}, nil)
		ctx.didResolver.EXPECT().Resolve(authorizerDID, gomock.Any()).Return(getAuthorizerDIDDocument(), nil, nil).AnyTimes()
		ctx.serviceResolver.EXPECT().GetCompoundServiceEndpoint(authorizerDID, expectedService, services.OAuthEndpointType, true).Return(expectedAudience, nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)
		ctx.keyStore.EXPECT().SignJWT(gomock.Any(), gomock.Any(), gomock.Any(), authorizerSigningKeyID).Return("expectedAT", nil)
		ctx.contractNotary.EXPECT().VerifyVP(gomock.Any(), nil).Return(services.TestVPVerificationResult{
			Val:         contract.Valid,
			DAttributes: map[string]string{"name": "Henk de Vries"},
			CAttributes: map[string]string{"legal_entity": "CareBears", "legal_entity_city": "Caretown"},
		}, nil)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

		tokenCtx := validContext(t)
		signToken(tokenCtx)

		response, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})
		require.Nil(t, err) // using NoError casts it to error, weirdly causing it to be non-nil
		assert.Equal(t, "expectedAT", response.AccessToken)
	})

	t.Run("kid does not match issuer (token request)", func(t *testing.T) {
		testCtx := createContext(t)
		otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		otherKeyID := "did:nuts:other#key-1"
		testCtx.keyResolver.EXPECT().ResolveKeyByID(otherKeyID, gomock.Any(), resolver.NutsSigningKeyType).Return(otherKey.Public(), nil).AnyTimes()

		ctx := validContext(t)
		ctx.jwtBearerToken.Remove(userIdentityClaim)
		ctx.jwtBearerToken.Remove(vcClaim)
		signTokenWithKeyAndHeaders(ctx, otherKey, otherKeyID, nil)

		response, err := testCtx.oauthService.CreateAccessToken(testCtx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: ctx.rawJwtBearerToken})

		assert.Nil(t, response)
		require.NotNil(t, err)
		assert.Equal(t, "invalid_request", string(err.Code))
		assert.Contains(t, err.Description, "does not match signing key DID")
	})

	t.Run("missing organization credential", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{}, nil)
		ctx.didResolver.EXPECT().Resolve(authorizerDID, gomock.Any()).Return(getAuthorizerDIDDocument(), nil, nil).AnyTimes()

		tokenCtx := validContext(t)
		signToken(tokenCtx)

		_, err := ctx.oauthService.CreateAccessToken(ctx.audit, services.CreateAccessTokenRequest{RawJwtBearerToken: tokenCtx.rawJwtBearerToken})
		require.NotNil(t, err)
	})
}

func TestService_validateIssuer(t *testing.T) {
	searchTerms := []vcr.SearchTerm{
		{IRIPath: jsonld.CredentialSubjectPath, Value: requesterDID.String()},
		{IRIPath: jsonld.OrganizationNamePath, Type: vcr.NotNil},
		{IRIPath: jsonld.OrganizationCityPath, Type: vcr.NotNil},
	}
	testCredential := vc.VerifiableCredential{}
	_ = json.Unmarshal([]byte(jsonld.TestOrganizationCredential), &testCredential)

	t.Run("ok", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential}, nil)

		err := ctx.oauthService.validateIssuer(tokenCtx)
		require.NoError(t, err)
		require.Len(t, tokenCtx.requesterOrganizationIdentities, 1)
		assert.Equal(t, "CareBears", tokenCtx.requesterOrganizationIdentities[0].name)
	})
	t.Run("ok - multiple creds", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{testCredential, testCredential}, nil)

		err := ctx.oauthService.validateIssuer(tokenCtx)
		require.NoError(t, err)
		assert.Len(t, tokenCtx.requesterOrganizationIdentities, 2)
	})
	t.Run("invalid issuer", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.IssuerKey, "not a urn")

		err := ctx.oauthService.validateIssuer(tokenCtx)
		assert.ErrorIs(t, err, did.ErrInvalidDID)
	})
	t.Run("unable to resolve credential", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).Return(requesterSigningKey.Public(), nil)
		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return(nil, errors.New("error occurred"))

		err := ctx.oauthService.validateIssuer(tokenCtx)
		assert.EqualError(t, err, "invalid jwt.issuer: error occurred")
	})
	t.Run("no matching credential", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).Return(requesterSigningKey.Public(), nil)
		ctx.nameResolver.EXPECT().Search(context.Background(), searchTerms, false, gomock.Any()).Return([]vc.VerifiableCredential{}, nil)

		err := ctx.oauthService.validateIssuer(tokenCtx)
		assert.EqualError(t, err, "requester has no trusted organization VC")
	})
	t.Run("unable to resolve key", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(nil, fmt.Errorf("not found"))

		err := ctx.oauthService.validateIssuer(tokenCtx)
		assert.EqualError(t, err, "invalid jwt.issuer key ID: not found")
	})
}

func TestService_validateSubject(t *testing.T) {
	t.Run("subject managed", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.SubjectKey, authorizerDID.String())

		ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		err := ctx.oauthService.validateSubject(ctx.audit, tokenCtx)
		assert.NoError(t, err)
	})
	t.Run("missing subject", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Remove("sub")

		err := ctx.oauthService.validateSubject(ctx.audit, tokenCtx)
		assert.EqualError(t, err, "invalid jwt.subject: missing")
	})
	t.Run("invalid subject", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.SubjectKey, "not a urn")

		err := ctx.oauthService.validateSubject(ctx.audit, tokenCtx)
		assert.ErrorIs(t, err, did.ErrInvalidDID)
	})
	t.Run("subject not managed by this node", func(t *testing.T) {
		ctx := createContext(t)

		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.SubjectKey, authorizerDID.String())

		ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(false, nil)

		err := ctx.oauthService.validateSubject(ctx.audit, tokenCtx)

		assert.ErrorContains(t, err, "is not managed by this node")
	})
}

func TestService_validatePurposeOfUse(t *testing.T) {
	t.Run("error - no purposeOfUse", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Remove(purposeOfUseClaim)

		err := ctx.oauthService.validatePurposeOfUse(tokenCtx)

		assert.EqualError(t, err, "no purposeOfUse given")
	})

	t.Run("ok", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)

		err := ctx.oauthService.validatePurposeOfUse(tokenCtx)

		assert.NoError(t, err)
	})
}

func TestService_validateAud(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		ctx.didResolver.EXPECT().Resolve(authorizerDID, gomock.Any()).Return(getAuthorizerDIDDocument(), nil, nil).AnyTimes()
		ctx.serviceResolver.EXPECT().GetCompoundServiceEndpoint(authorizerDID, expectedService, services.OAuthEndpointType, true).Return(expectedAudience, nil)

		err := ctx.oauthService.validateAudience(tokenCtx)

		assert.NoError(t, err)
	})

	t.Run("error - no audience", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.AudienceKey, []string{})

		err := ctx.oauthService.validateAudience(tokenCtx)

		assert.EqualError(t, err, "aud does not contain a single URI")
	})

	t.Run("error - endpoint resolve returns error", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		ctx.serviceResolver.EXPECT().GetCompoundServiceEndpoint(authorizerDID, expectedService, services.OAuthEndpointType, true).Return("", resolver.ErrNotFound)

		err := ctx.oauthService.validateAudience(tokenCtx)

		assert.Equal(t, resolver.ErrNotFound, err)
	})

	t.Run("error - wrong audience", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.AudienceKey, []string{"not_the_right_audience"})
		ctx.serviceResolver.EXPECT().GetCompoundServiceEndpoint(authorizerDID, expectedService, services.OAuthEndpointType, true).Return(expectedAudience, nil)

		err := ctx.oauthService.validateAudience(tokenCtx)

		assert.EqualError(t, err, "aud does not contain correct endpoint URL")
	})
}

func TestService_validateAuthorizationCredentials(t *testing.T) {
	ctx := createContext(t)

	t.Run("ok", func(t *testing.T) {
		tokenCtx := validContext(t)
		signToken(tokenCtx)

		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)
		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		require.NoError(t, err)

		assert.NotNil(t, tokenCtx.credentialIDs)
		assert.Equal(t, "did:nuts:GvkzxsezHvEc8nGhgz6Xo3jbqkHwswLmWw3CYtCm7hAW#38E90E8C-F7E5-4333-B63A-F9DD155A0272", tokenCtx.credentialIDs[0])
	})

	t.Run("ok - no authorization credentials", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Remove(vcClaim)
		signToken(tokenCtx)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.NoError(t, err)
	})

	t.Run("ok - empty list", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(vcClaim, []interface{}{})
		signToken(tokenCtx)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.NoError(t, err)
	})

	t.Run("error - wrong vcs contents", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(vcClaim, "not a vc")
		signToken(tokenCtx)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: field does not contain an array of credentials")
	})

	t.Run("error - wrong vcs contents 2", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(vcClaim, []interface{}{"}"})
		signToken(tokenCtx)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: cannot unmarshal authorization credential: jwt.Parse: failed to parse token: unknown payload type (payload is not JWT?)")
	})

	t.Run("error - jwt.iss <> credentialSubject.ID mismatch", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.IssuerKey, "unknown")
		signToken(tokenCtx)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "credentialSubject.ID did:nuts:B8PUHs2AUHbFF1xLLK4eZjgErEcMXHxs68FteY7NDtCY of authorization credential with ID: did:nuts:GvkzxsezHvEc8nGhgz6Xo3jbqkHwswLmWw3CYtCm7hAW#38E90E8C-F7E5-4333-B63A-F9DD155A0272 does not match jwt.iss: unknown")
	})

	t.Run("error - jwt.sub <> issuer mismatch", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.SubjectKey, "unknown")
		signToken(tokenCtx)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "issuer did:nuts:GvkzxsezHvEc8nGhgz6Xo3jbqkHwswLmWw3CYtCm7hAW of authorization credential with ID: did:nuts:GvkzxsezHvEc8nGhgz6Xo3jbqkHwswLmWw3CYtCm7hAW#38E90E8C-F7E5-4333-B63A-F9DD155A0272 does not match jwt.sub: unknown")
	})

	t.Run("error - invalid credential", func(t *testing.T) {
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.SubjectKey, "unknown")
		signToken(tokenCtx)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(vcrTypes.ErrRevoked)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: credential is revoked")
	})

	// withOtherCredential returns a valid context of which the vcs claim contains the valid authorization credential and the given credential
	withOtherCredential := func(t *testing.T, otherCredential map[string]interface{}) *validationContext {
		tokenCtx := validContext(t)
		var credMaps []interface{}
		require.NoError(t, tokenCtx.jwtBearerToken.Get(vcClaim, &credMaps))
		require.NoError(t, tokenCtx.jwtBearerToken.Set(vcClaim, append(credMaps, otherCredential)))
		signToken(tokenCtx)
		return tokenCtx
	}
	const authCredentialID = "did:nuts:GvkzxsezHvEc8nGhgz6Xo3jbqkHwswLmWw3CYtCm7hAW#38E90E8C-F7E5-4333-B63A-F9DD155A0272"
	const otherDID = "did:nuts:CuE3qeFGGLhEAS3gKzhMCeqd1dGa9at5JCbmCfyMU2Ep"

	t.Run("ok - other credential of the requester", func(t *testing.T) {
		ctx := createContext(t)
		const otherCredentialID = "did:nuts:B8PUHs2AUHbFF1xLLK4eZjgErEcMXHxs68FteY7NDtCY#self-issued"
		tokenCtx := withOtherCredential(t, map[string]interface{}{
			"id":                otherCredentialID,
			"type":              []interface{}{"VerifiableCredential", "SomeCredential"},
			"issuer":            requesterDID.String(),
			"credentialSubject": map[string]interface{}{"id": requesterDID.String()},
		})
		// both the authorization credential and the other credential are verified
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).Times(2)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		require.NoError(t, err)
		assert.Equal(t, []string{authCredentialID, otherCredentialID}, tokenCtx.credentialIDs)
	})

	t.Run("error - other credential fails verification", func(t *testing.T) {
		// e.g. a copy of someone else's credential, altered to have the requester as credentialSubject
		ctx := createContext(t)
		const otherCredentialID = otherDID + "#altered"
		tokenCtx := withOtherCredential(t, map[string]interface{}{
			"id":                otherCredentialID,
			"type":              []interface{}{"VerifiableCredential", "SomeCredential"},
			"issuer":            otherDID,
			"credentialSubject": map[string]interface{}{"id": requesterDID.String()},
		})
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).DoAndReturn(func(cred vc.VerifiableCredential, _ bool, _ bool, _ *time.Time) error {
			if cred.ID.String() == otherCredentialID {
				return errors.New("invalid signature")
			}
			return nil
		}).Times(2)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: invalid signature")
		assert.Empty(t, tokenCtx.credentialIDs)
	})

	t.Run("error - other credential with ID that does not start with its issuer", func(t *testing.T) {
		// e.g. a credential issued by the requester to itself, with the ID of someone else's credential
		ctx := createContext(t)
		const otherCredentialID = otherDID + "#someone-elses-credential"
		tokenCtx := withOtherCredential(t, map[string]interface{}{
			"id":                otherCredentialID,
			"type":              []interface{}{"VerifiableCredential", "SomeCredential"},
			"issuer":            requesterDID.String(),
			"credentialSubject": map[string]interface{}{"id": requesterDID.String()},
		})
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).Times(2)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: ID of credential with ID: "+otherCredentialID+" must start with its issuer: "+requesterDID.String())
		assert.Empty(t, tokenCtx.credentialIDs)
	})

	t.Run("error - other credential with another subject", func(t *testing.T) {
		ctx := createContext(t)
		const otherCredentialID = otherDID + "#someone-elses-credential"
		tokenCtx := withOtherCredential(t, map[string]interface{}{
			"id":                otherCredentialID,
			"type":              []interface{}{"VerifiableCredential", "SomeCredential"},
			"issuer":            otherDID,
			"credentialSubject": map[string]interface{}{"id": otherDID},
		})
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).AnyTimes()

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: credentialSubject.ID "+otherDID+" of credential with ID: "+otherCredentialID+" does not match jwt.iss: "+requesterDID.String())
		assert.NotContains(t, tokenCtx.credentialIDs, otherCredentialID)
	})

	t.Run("error - other credential without credentialSubject.id", func(t *testing.T) {
		ctx := createContext(t)
		const otherCredentialID = otherDID + "#no-subject-id"
		tokenCtx := withOtherCredential(t, map[string]interface{}{
			"id":                otherCredentialID,
			"type":              []interface{}{"VerifiableCredential", "SomeCredential"},
			"issuer":            otherDID,
			"credentialSubject": map[string]interface{}{"name": "test"},
		})
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).AnyTimes()

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.ErrorContains(t, err, "invalid jwt.vcs: credential with ID: "+otherCredentialID+": unable to get subject DID from VC")
		assert.NotContains(t, tokenCtx.credentialIDs, otherCredentialID)
	})

	t.Run("error - other credential with multiple credentialSubjects", func(t *testing.T) {
		ctx := createContext(t)
		const otherCredentialID = otherDID + "#multiple-subjects"
		tokenCtx := withOtherCredential(t, map[string]interface{}{
			"id":     otherCredentialID,
			"type":   []interface{}{"VerifiableCredential", "SomeCredential"},
			"issuer": otherDID,
			"credentialSubject": []interface{}{
				map[string]interface{}{"id": requesterDID.String()},
				map[string]interface{}{"id": requesterDID.String()},
			},
		})
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).AnyTimes()

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: credential with ID: "+otherCredentialID+" must have exactly one credentialSubject")
		assert.NotContains(t, tokenCtx.credentialIDs, otherCredentialID)
	})

	t.Run("error - authorization credential without ID", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		var credMaps []interface{}
		require.NoError(t, tokenCtx.jwtBearerToken.Get(vcClaim, &credMaps))
		credMap := credMaps[0].(map[string]interface{})
		delete(credMap, "id")
		tokenCtx.jwtBearerToken.Set(vcClaim, []interface{}{credMap})
		signToken(tokenCtx)
		ctx.verifier.EXPECT().Verify(gomock.Any(), true, true, gomock.Any()).Return(nil).AnyTimes()

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: credential without ID")
		assert.Empty(t, tokenCtx.credentialIDs)
	})

	t.Run("error - other credential without ID", func(t *testing.T) {
		ctx := createContext(t)
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(vcClaim, []interface{}{map[string]interface{}{"type": []interface{}{"VerifiableCredential"}}})
		signToken(tokenCtx)

		err := ctx.oauthService.validateAuthorizationCredentials(tokenCtx)

		assert.EqualError(t, err, "invalid jwt.vcs: credential without ID")
		assert.Empty(t, tokenCtx.credentialIDs)
	})
}

func TestService_parseAndValidateJwtBearerToken(t *testing.T) {
	ctx := createContext(t)

	t.Run("malformed JWTs", func(t *testing.T) {
		tokenCtx := &validationContext{
			rawJwtBearerToken: "foo",
		}
		err := ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.Nil(t, tokenCtx.jwtBearerToken)
		assert.Equal(t, "jws.ParseString: failed to parse string: jws.Parse: failed to parse compact format: jws.Parse: invalid compact serialization format: jwsbb: invalid number of segments", err.Error())

		tokenCtx2 := &validationContext{
			rawJwtBearerToken: "123.456.787",
		}
		err = ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx2)
		assert.Nil(t, tokenCtx.jwtBearerToken)
		// the rendering of the invalid character in the error message differs between Go versions
		assert.ErrorContains(t, err, "jws.ParseString: failed to parse string: jws.Parse: failed to parse compact format: failed to parse JOSE headers: invalid character ")
	})

	t.Run("wrong signing algorithm", func(t *testing.T) {
		keyID := "did:nuts:somedid#key-id"
		secret := []byte("test-hmac-secret")

		ctx.keyResolver.EXPECT().ResolveKeyByID(keyID, nil, resolver.NutsSigningKeyType).Return(secret, nil)

		token := jwt.New()
		hdrs := jws.NewHeaders()
		hdrs.Set(jws.KeyIDKey, keyID)
		signedToken, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), secret, jws.WithProtectedHeaders(hdrs)))
		require.NoError(t, err)

		tokenCtx := &validationContext{
			rawJwtBearerToken: string(signedToken),
		}
		err = ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.Nil(t, tokenCtx.jwtBearerToken)
		assert.Equal(t, "token signing algorithm is not supported: HS256", err.Error())
	})

	t.Run("valid token", func(t *testing.T) {
		tokenCtx := validContext(t)
		signToken(tokenCtx)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).Return(requesterSigningKey.PublicKey, nil)

		err := ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.NoError(t, err)
		iss, _ := tokenCtx.jwtBearerToken.Issuer()
		assert.Equal(t, requesterDID.String(), iss)
		assert.Equal(t, requesterSigningKeyID, tokenCtx.kid)
	})

	t.Run("kid does not match issuer", func(t *testing.T) {
		otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		otherKeyID := "did:nuts:other#key-1"
		tokenCtx := validContext(t)
		signTokenWithKeyAndHeaders(tokenCtx, otherKey, otherKeyID, nil)

		ctx.keyResolver.EXPECT().ResolveKeyByID(otherKeyID, nil, resolver.NutsSigningKeyType).Return(otherKey.Public(), nil)

		err := ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.EqualError(t, err, "token issuer ("+requesterDID.String()+") does not match signing key DID (did:nuts:other)")
	})

	t.Run("missing kid", func(t *testing.T) {
		tokenCtx := validContext(t)
		signTokenWithKeyAndHeaders(tokenCtx, requesterSigningKey, "", nil)

		err := ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.EqualError(t, err, "missing kid header")
	})

	t.Run("valid token with clock diff", func(t *testing.T) {
		// a token created 7 seconds ago, expired 2 seconds ago (5s validity).
		// But due to clock skew of 5 seconds, it should still be valid.
		ctx := createContext(t)
		ctx.oauthService.clockSkew = 5 * time.Second
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.IssuedAtKey, time.Now().Add(-7*time.Second))
		tokenCtx.jwtBearerToken.Set(jwt.ExpirationKey, time.Now().Add(-2*time.Second))
		signToken(tokenCtx)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).Return(requesterSigningKey.PublicKey, nil)

		err := ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.NoError(t, err)
	})

	t.Run("expired token", func(t *testing.T) {
		// a token created 10 minutes ago, valid until 4 minutes ago. Just a very small clock skew allowed, so it should be expired.
		ctx := createContext(t)
		ctx.oauthService.clockSkew = 1 * time.Millisecond // because 0 multiplied by 0 equals 0, rather use 1 millisecond (small clock skew), better test.
		tokenCtx := validContext(t)
		tokenCtx.jwtBearerToken.Set(jwt.IssuedAtKey, time.Now().Add(-10*time.Minute))
		tokenCtx.jwtBearerToken.Set(jwt.ExpirationKey, time.Now().Add(-4*time.Minute))
		signToken(tokenCtx)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).Return(requesterSigningKey.PublicKey, nil)

		err := ctx.oauthService.parseAndValidateJwtBearerToken(tokenCtx)
		assert.EqualError(t, err, "jwt.ParseString: failed to parse string: jwt.Validate: validation failed: \"exp\" not satisfied: token is expired")
	})
}

func TestService_buildAccessToken(t *testing.T) {
	t.Run("build an access token", func(t *testing.T) {
		ctx := createContext(t)
		ctx.oauthService.accessTokenLifeSpan = secureAccessTokenLifeSpan * 10 // ignored by secureMode == true
		ctx.oauthService.Configure(5000, true)

		ctx.keyResolver.EXPECT().ResolveKey(authorizerDID, gomock.Any(), resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKeyID, authorizerSigningKey, nil)

		var actualClaims map[string]interface{}
		ctx.keyStore.EXPECT().SignJWT(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, inputClaims map[string]interface{}, headers map[string]interface{}, kid string) (token string, err error) {
				actualClaims = inputClaims
				return "expectedAT", nil
			})

		presentation := services.TestVPVerificationResult{
			Val: contract.Valid,
			DAttributes: map[string]string{
				services.AssuranceLevelClaim:  "low",
				services.InitialsTokenClaim:   "T.",
				services.FamilyNameTokenClaim: "Tester",
				services.UserRoleClaim:        "Developer",
				services.UsernameClaim:        "1234567890",
			},
		}
		token, accessToken, err := ctx.oauthService.buildAccessToken(audit.TestContext(), requesterDID, authorizerDID, "", &presentation, []string{"credential"})

		assert.Nil(t, err)
		assert.Equal(t, "expectedAT", token)
		assert.Equal(t, secureAccessTokenLifeSpan, time.Duration(accessToken.Expiration-accessToken.IssuedAt)*time.Second)
		assert.Equal(t, authorizerDID.String(), actualClaims["iss"])
		assert.Equal(t, "low", actualClaims["assurance_level"])
		assert.Equal(t, "T.", actualClaims["initials"])
		assert.Equal(t, "Tester", actualClaims["family_name"])
		assert.Equal(t, "Developer", actualClaims["user_role"])
		assert.Equal(t, "1234567890", actualClaims["username"])
		actualCredentials, ok := actualClaims["vcs"].([]interface{})
		require.True(t, ok)
		assert.Equal(t, "credential", actualCredentials[0])
	})
}

func TestService_IntrospectAccessToken(t *testing.T) {
	t.Run("validate access token", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		// First build an access token (signed by authorizer's key, matching iss)
		tokenCtx := validAccessToken()
		signAccessToken(tokenCtx)

		// Then validate it
		claims, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		require.NoError(t, err)
		require.NotNil(t, claims)

		subject, _ := tokenCtx.jwtBearerToken.Subject()
		issuer, _ := tokenCtx.jwtBearerToken.Issuer()
		issuedAt, _ := tokenCtx.jwtBearerToken.IssuedAt()
		expiration, _ := tokenCtx.jwtBearerToken.Expiration()
		assert.Equal(t, subject, claims.Subject)
		assert.Equal(t, issuer, claims.Issuer)
		assert.Equal(t, issuedAt.Unix(), claims.IssuedAt)
		assert.Equal(t, expiration.Unix(), claims.Expiration)
		assert.Equal(t, expectedService, claims.Service)
	})

	t.Run("invalid signature", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		// Build a token with correct claims and kid, but sign with a different key
		tokenCtx := validAccessToken()
		wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		signTokenWithKeyAndHeaders(tokenCtx, wrongKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		// Signature verification should fail
		claims, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)

		require.EqualError(t, err, "jwt.ParseString: failed to parse string: signature verification failed for ES256: invalid ECDSA signature")
		require.Nil(t, claims)
	})

	t.Run("private key not present", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(false, nil)

		tokenCtx := validAccessToken()
		signAccessToken(tokenCtx)

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.Error(t, err)
	})

	t.Run("key not present on DID", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)
		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(nil, resolver.ErrNotFound)

		tokenCtx := validAccessToken()
		signAccessToken(tokenCtx)

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.Error(t, err)
	})

	t.Run("rejects JWT with wrong typ header", func(t *testing.T) {
		ctx := createContext(t)

		// JWT library defaults typ to "JWT" when not explicitly set.
		// Both explicit typ:"JWT" and default typ:"JWT" must be rejected.
		tokenCtx := validAccessToken()
		signTokenWithKeyAndHeaders(tokenCtx, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "JWT"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.EqualError(t, err, "invalid JWT typ header (expected 'at+jwt', got 'JWT')")
	})

	t.Run("rejects VP JWT replayed as access token", func(t *testing.T) {
		ctx := createContext(t)

		// Construct a VP JWT: typ=JWT, sub set, vp claim present, no iss or service
		vpClaims := map[string]interface{}{
			jwt.SubjectKey:    requesterDID.String(),
			jwt.JwtIDKey:      requesterDID.String() + "#vp-id",
			jwt.NotBeforeKey:  time.Now().Unix(),
			jwt.ExpirationKey: time.Now().Add(5 * time.Minute).Unix(),
			"vp": map[string]interface{}{
				"@context":             []string{"https://www.w3.org/2018/credentials/v1"},
				"type":                 []string{"VerifiablePresentation"},
				"verifiableCredential": []interface{}{},
			},
		}
		token := jwt.New()
		for k, v := range vpClaims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token, kid: requesterSigningKeyID}
		signTokenWithKeyAndHeaders(tokenCtx, requesterSigningKey, requesterSigningKeyID, map[string]interface{}{"typ": "JWT"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.EqualError(t, err, "invalid JWT typ header (expected 'at+jwt', got 'JWT')")
	})

	t.Run("rejects token with missing service claim", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, requesterSigningKeyID).Return(true, nil)

		// Valid AT structure but without the service claim
		claims := map[string]interface{}{
			jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
			jwt.IssuedAtKey:   time.Now().UTC(),
			jwt.SubjectKey:    requesterDID.String(),
			jwt.IssuerKey:     authorizerDID.String(),
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token, kid: requesterSigningKeyID}
		signTokenWithKeyAndHeaders(tokenCtx, requesterSigningKey, requesterSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, `"service" not satisfied: required claim not found`)
	})

	t.Run("rejects token with missing iss claim", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, requesterSigningKeyID).Return(true, nil)

		// AT with service but no issuer
		claims := map[string]interface{}{
			jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
			jwt.IssuedAtKey:   time.Now().UTC(),
			jwt.SubjectKey:    requesterDID.String(),
			"service":         expectedService,
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token, kid: requesterSigningKeyID}
		signTokenWithKeyAndHeaders(tokenCtx, requesterSigningKey, requesterSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, `"iss" not satisfied: required claim not found`)
	})

	t.Run("rejects token with iss/kid DID mismatch", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(requesterSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(requesterSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, requesterSigningKeyID).Return(true, nil)

		// iss is authorizerDID but kid belongs to requesterDID — DID mismatch
		claims := map[string]interface{}{
			jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
			jwt.IssuedAtKey:   time.Now().UTC(),
			jwt.SubjectKey:    requesterDID.String(),
			jwt.IssuerKey:     authorizerDID.String(),
			"service":         expectedService,
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token, kid: requesterSigningKeyID}
		signTokenWithKeyAndHeaders(tokenCtx, requesterSigningKey, requesterSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, "token issuer")
		assert.ErrorContains(t, err, "does not match signing key DID")
	})

	t.Run("rejects token without exp claim", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		claims := map[string]interface{}{
			jwt.IssuedAtKey: time.Now().UTC(),
			jwt.SubjectKey:  requesterDID.String(),
			jwt.IssuerKey:   authorizerDID.String(),
			"service":       expectedService,
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token}
		signTokenWithKeyAndHeaders(tokenCtx, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, `required claim "exp" is missing`)
	})

	t.Run("rejects token without iat claim", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		claims := map[string]interface{}{
			jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
			jwt.SubjectKey:    requesterDID.String(),
			jwt.IssuerKey:     authorizerDID.String(),
			"service":         expectedService,
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token}
		signTokenWithKeyAndHeaders(tokenCtx, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, `required claim "iat" is missing`)
	})

	t.Run("rejects token with excessive lifetime", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		now := time.Now()
		claims := map[string]interface{}{
			jwt.IssuedAtKey:   now.Unix(),
			jwt.ExpirationKey: now.Add(1 * time.Hour).Unix(), // way beyond 60s
			jwt.SubjectKey:    requesterDID.String(),
			jwt.IssuerKey:     authorizerDID.String(),
			"service":         expectedService,
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token}
		signTokenWithKeyAndHeaders(tokenCtx, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, "between exp and iat exceeds 1m0s")
	})

	t.Run("max declared lifetime tracks configured accessTokenLifeSpan (non-strict mode)", func(t *testing.T) {
		// In non-strict mode, operators may configure a longer AT lifespan than 60s.
		// Introspection must accept tokens whose declared exp-iat is within that
		// configured cap, and reject those exceeding it. Regression test for the
		// inconsistency where introspection used a hardcoded 60s while issuance
		// used the configured value (so an operator with accesstokenlifespan=300
		// would issue 5-minute tokens that introspect would reject).
		buildToken := func(declaredLifetime time.Duration) string {
			now := time.Now()
			tokenCtx := &validationContext{jwtBearerToken: jwt.New()}
			for k, v := range map[string]interface{}{
				jwt.IssuedAtKey:   now.Unix(),
				jwt.ExpirationKey: now.Add(declaredLifetime).Unix(),
				jwt.SubjectKey:    requesterDID.String(),
				jwt.IssuerKey:     authorizerDID.String(),
				"service":         expectedService,
			} {
				_ = tokenCtx.jwtBearerToken.Set(k, v)
			}
			signTokenWithKeyAndHeaders(tokenCtx, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})
			return tokenCtx.rawJwtBearerToken
		}

		t.Run("accepts a token within the configured cap (would be rejected by the old 60s hardcoded cap)", func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.accessTokenLifeSpan = 5 * time.Minute
			ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
			ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

			_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, buildToken(5*time.Minute))
			assert.NoError(t, err)
		})

		t.Run("rejects a token exceeding the configured cap", func(t *testing.T) {
			ctx := createContext(t)
			ctx.oauthService.accessTokenLifeSpan = 5 * time.Minute
			ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
			ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

			_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, buildToken(6*time.Minute))
			assert.ErrorContains(t, err, "between exp and iat exceeds 5m0s")
		})
	})

	t.Run("rejects expired token", func(t *testing.T) {
		ctx := createContext(t)

		ctx.keyResolver.EXPECT().ResolveKeyByID(authorizerSigningKeyID, nil, resolver.NutsSigningKeyType).MinTimes(1).Return(authorizerSigningKey.Public(), nil)
		ctx.keyStore.EXPECT().Exists(ctx.audit, authorizerSigningKeyID).Return(true, nil)

		now := time.Now()
		claims := map[string]interface{}{
			jwt.IssuedAtKey:   now.Add(-15 * time.Minute).Unix(),
			jwt.ExpirationKey: now.Add(-10 * time.Minute).Unix(),
			jwt.SubjectKey:    requesterDID.String(),
			jwt.IssuerKey:     authorizerDID.String(),
			"service":         expectedService,
		}
		token := jwt.New()
		for k, v := range claims {
			_ = token.Set(k, v)
		}
		tokenCtx := &validationContext{jwtBearerToken: token}
		signTokenWithKeyAndHeaders(tokenCtx, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})

		_, err := ctx.oauthService.IntrospectAccessToken(ctx.audit, tokenCtx.rawJwtBearerToken)
		assert.ErrorContains(t, err, "\"exp\" not satisfied")
	})
}

func TestAuth_Configure(t *testing.T) {
	t.Run("ok - config valid", func(t *testing.T) {
		ctx := createContext(t)

		err := ctx.oauthService.Configure(1000*60, true)

		assert.NoError(t, err)
		assert.Equal(t, time.Minute, ctx.oauthService.clockSkew)
		assert.True(t, ctx.oauthService.secureMode)
	})
}

func validContext(t *testing.T) *validationContext {
	usi := vc.VerifiablePresentation{Type: []ssi.URI{ssi.MustParseURI("TestPresentation")}}

	cred := test.ValidNutsAuthorizationCredential(t)
	credString, _ := json.Marshal(cred)
	credMap := map[string]interface{}{}
	_ = json.Unmarshal(credString, &credMap)

	claims := map[string]interface{}{
		jwt.AudienceKey:   expectedAudience,
		jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
		jwt.JwtIDKey:      "a005e81c-6749-4967-b01c-495228fcafb4",
		jwt.IssuedAtKey:   time.Now().UTC(),
		jwt.IssuerKey:     requesterDID.String(),
		jwt.NotBeforeKey:  0,
		jwt.SubjectKey:    authorizerDID.String(),
		userIdentityClaim: usi,
		purposeOfUseClaim: expectedService,
		vcClaim:           []interface{}{credMap},
	}
	token := jwt.New()
	for k, v := range claims {
		if err := token.Set(k, v); err != nil {
			panic(err)
		}
	}
	return &validationContext{
		jwtBearerToken: token,
		kid:            requesterSigningKeyID,
		purposeOfUse:   expectedService,
	}
}

func validAccessToken() *validationContext {
	usi := vc.VerifiablePresentation{Type: []ssi.URI{ssi.MustParseURI("TestPresentation")}}

	claims := map[string]interface{}{
		jwt.AudienceKey:   expectedAudience,
		jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
		jwt.JwtIDKey:      "a005e81c-6749-4967-b01c-495228fcafb4",
		jwt.IssuedAtKey:   time.Now().UTC(),
		jwt.SubjectKey:    requesterDID.String(),
		jwt.NotBeforeKey:  0,
		jwt.IssuerKey:     authorizerDID.String(),
		userIdentityClaim: usi,
		"service":         expectedService,
		vcClaim:           []string{"credential"},
	}
	token := jwt.New()
	for k, v := range claims {
		if err := token.Set(k, v); err != nil {
			panic(err)
		}
	}
	return &validationContext{
		jwtBearerToken: token,
		kid:            requesterSigningKeyID,
		purposeOfUse:   expectedService,
	}
}

func signToken(context *validationContext) {
	signTokenWithKeyAndHeaders(context, requesterSigningKey, requesterSigningKeyID, nil)
}

func signAccessToken(context *validationContext) {
	signTokenWithKeyAndHeaders(context, authorizerSigningKey, authorizerSigningKeyID, map[string]interface{}{"typ": "at+jwt"})
}

func signTokenWithKey(context *validationContext, key *ecdsa.PrivateKey) {
	signTokenWithKeyAndHeaders(context, key, requesterSigningKeyID, nil)
}

func signTokenWithKeyAndHeaders(context *validationContext, key *ecdsa.PrivateKey, kid string, extraHeaders map[string]interface{}) {
	hdrs := jws.NewHeaders()
	if err := hdrs.Set(jws.KeyIDKey, kid); err != nil {
		panic(err)
	}
	for k, v := range extraHeaders {
		if err := hdrs.Set(k, v); err != nil {
			panic(err)
		}
	}
	signedToken, err := jwt.Sign(context.jwtBearerToken, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		panic(err)
	}
	context.rawJwtBearerToken = string(signedToken)
}

type testContext struct {
	ctrl            *gomock.Controller
	contractNotary  *services.MockContractNotary
	keyStore        *crypto.MockKeyStore
	nameResolver    *vcr.MockFinder
	didResolver     *resolver.MockDIDResolver
	keyResolver     *resolver.MockKeyResolver
	serviceResolver *didman.MockCompoundServiceResolver
	oauthService    *authzServer
	verifier        *verifier2.MockVerifier
	audit           context.Context
}

var createContext = func(t *testing.T) *testContext {
	ctrl := gomock.NewController(t)

	contractNotaryMock := services.NewMockContractNotary(ctrl)
	privateKeyStore := crypto.NewMockKeyStore(ctrl)
	nameResolver := vcr.NewMockFinder(ctrl)
	keyResolver := resolver.NewMockKeyResolver(ctrl)
	serviceResolver := didman.NewMockCompoundServiceResolver(ctrl)
	didResolver := resolver.NewMockDIDResolver(ctrl)
	verifier := verifier2.NewMockVerifier(ctrl)

	return &testContext{
		ctrl:            ctrl,
		contractNotary:  contractNotaryMock,
		keyStore:        privateKeyStore,
		keyResolver:     keyResolver,
		nameResolver:    nameResolver,
		serviceResolver: serviceResolver,
		verifier:        verifier,
		didResolver:     didResolver,
		oauthService: &authzServer{
			keyResolver:         keyResolver,
			contractNotary:      contractNotaryMock,
			privateKeyStore:     privateKeyStore,
			vcFinder:            nameResolver,
			serviceResolver:     serviceResolver,
			vcVerifier:          verifier,
			jsonldManager:       jsonld.NewTestJSONLDManager(t),
			accessTokenLifeSpan: secureAccessTokenLifeSpan,
		},
		audit: audit.TestContext(),
	}
}
