/*
* Copyright (C) 2023 Nuts community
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

package iam

import (
	"context"
	"github.com/nuts-foundation/nuts-node/v6/audit"
	"github.com/nuts-foundation/nuts-node/v6/crypto/storage/spi"
	"github.com/nuts-foundation/nuts-node/v6/http/user"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/auth/oauth"
	"github.com/nuts-foundation/nuts-node/v6/mock"
	"github.com/nuts-foundation/nuts-node/v6/storage"
	"github.com/nuts-foundation/nuts-node/v6/vcr/issuer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestWrapper_handleUserLanding(t *testing.T) {
	userDetails := UserDetails{
		Id:   "test",
		Name: "John Doe",
		Role: "Caregiver",
	}
	redirectSession := RedirectSession{
		SubjectID: holderSubjectID,
		AccessTokenRequest: RequestUserAccessTokenRequestObject{
			Body: &RequestUserAccessTokenJSONRequestBody{
				Scope:               "first second",
				PreauthorizedUser:   &userDetails,
				AuthorizationServer: "https://example.com/oauth2/verifier",
			},
			SubjectID: holderSubjectID,
		},
	}

	// setup did document and keys
	vmId := did.DIDURL{
		DID:             holderDID,
		Fragment:        "key",
		DecodedFragment: "key",
	}
	key, _ := spi.GenerateKeyPair()
	didDocument := did.Document{ID: holderDID}
	vm, _ := did.NewVerificationMethod(vmId, ssi.JsonWebKey2020, did.DID{}, key.Public())
	didDocument.AddAssertionMethod(vm)

	serverMetadata := oauth.AuthorizationServerMetadata{
		Issuer:                     verifierClientID,
		AuthorizationEndpoint:      "https://example.com/authorize",
		TokenEndpoint:              "https://example.com/token",
		ClientIdSchemesSupported:   []string{entityClientIDScheme},
		VPFormats:                  oauth.DefaultOpenIDSupportedFormats(),
		RequireSignedRequestObject: true,
	}

	t.Run("ok", func(t *testing.T) {
		ctx := newTestClient(t)
		expectedURL := "https://example.com/authorize?client_id=https://example.com/oauth2/holder&request_uri=https://example.com/oauth2/holder/request.jwt/&request_uri_method=get"
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().Param("subjectID").Return(holderSubjectID).AnyTimes()
		httpRequest := &http.Request{
			Host: "example.com",
		}
		requestCtx, userSession := user.CreateTestSession(context.Background(), holderSubjectID)
		httpRequest = httpRequest.WithContext(requestCtx)
		echoCtx.EXPECT().Request().MinTimes(1).Return(httpRequest)
		echoCtx.EXPECT().Redirect(http.StatusFound, gomock.Any()).DoAndReturn(func(_ int, arg1 string) error {
			testAuthzReqRedirectURI(t, expectedURL, arg1)
			return nil
		})

		var employeeCredentialTemplate vc.VerifiableCredential
		var employeeCredentialOptions issuer.CredentialOptions
		ctx.vcIssuer.EXPECT().Issue(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, t vc.VerifiableCredential, o issuer.CredentialOptions) (*vc.VerifiableCredential, error) {
			employeeCredentialTemplate = t
			employeeCredentialOptions = o
			return &t, nil
		})
		ctx.iamClient.EXPECT().AuthorizationServerMetadata(gomock.Any(), verifierURL.String()).Return(&serverMetadata, nil)
		ctx.jar.EXPECT().Create(holderDID, holderURL.String(), verifierURL.String(), gomock.Any()).DoAndReturn(func(client did.DID, clientID string, authServerURL string, modifier requestObjectModifier) jarRequest {
			req := createJarRequest(client, clientID, authServerURL, modifier)
			params := req.Claims

			// check the parameters
			assert.Equal(t, "first second", params["scope"])
			assert.NotEmpty(t, params["state"])
			return req
		})

		store := ctx.client.userRedirectStore()
		err := store.Put("token", redirectSession)
		require.NoError(t, err)

		err = ctx.client.handleUserLanding(echoCtx)
		require.NoError(t, err)
		// check for issued NutsEmployeeCredential in session wallet
		require.NoError(t, err)
		require.Equal(t, holderSubjectID, userSession.SubjectID)
		require.Len(t, userSession.Wallet.Credentials, 1)
		// check the JWK can be parsed and contains a private key
		sessionKey, err := jwk.ParseKey(userSession.Wallet.JWK)
		require.NoError(t, err)
		assert.NotEmpty(t, sessionKey.KeyID)
		assert.Equal(t, jwa.EC(), sessionKey.KeyType())
		// check for details of issued NutsEmployeeCredential
		assert.Equal(t, "NutsEmployeeCredential", employeeCredentialTemplate.Type[0].String())
		employeeCredentialSubject := employeeCredentialTemplate.CredentialSubject[0]
		assert.True(t, strings.HasPrefix(employeeCredentialSubject["id"].(string), "did:jwk:"))
		assert.Equal(t, userDetails.Id, employeeCredentialSubject["identifier"])
		assert.Equal(t, userDetails.Name, employeeCredentialSubject["name"])
		assert.Equal(t, userDetails.Role, employeeCredentialSubject["roleName"])
		// check issuance options
		assert.False(t, employeeCredentialOptions.Public)
		assert.False(t, employeeCredentialOptions.Publish)
		assert.False(t, employeeCredentialOptions.WithStatusListRevocation)
		assert.Equal(t, vc.JWTCredentialProofFormat, employeeCredentialOptions.Format)

		// check for deleted token
		err = store.Get("token", &RedirectSession{})
		assert.Error(t, err)
	})
	t.Run("error - authorization endpoint disabled", func(t *testing.T) {
		publicURL, _ := url.Parse("https://example.com")
		ctx := newCustomTestClient(t, publicURL, false)
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token").AnyTimes()
		echoCtx.EXPECT().Param("subjectID").Return(holderSubjectID).AnyTimes()
		// no user session in the request context: the middleware is skipped when the endpoint is disabled
		echoCtx.EXPECT().Request().Return(&http.Request{Host: "example.com"}).AnyTimes()
		require.NoError(t, ctx.client.userRedirectStore().Put("token", redirectSession))

		err := ctx.client.handleUserLanding(echoCtx)

		require.Error(t, err)
		var oauthErr oauth.OAuth2Error
		require.ErrorAs(t, err, &oauthErr)
		assert.Equal(t, oauth.InvalidRequest, oauthErr.Code)
		assert.Equal(t, "authorization endpoint is disabled", oauthErr.Description)
	})
	t.Run("error - no user session", func(t *testing.T) {
		ctx := newTestClient(t)
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().Param("subjectID").Return(holderSubjectID).AnyTimes()
		echoCtx.EXPECT().Request().Return(&http.Request{Host: "example.com"}).AnyTimes()
		require.NoError(t, ctx.client.userRedirectStore().Put("token", redirectSession))

		err := ctx.client.handleUserLanding(echoCtx)

		assert.Error(t, err)
	})
	t.Run("error - token was created for another subject", func(t *testing.T) {
		ctx := newTestClient(t)
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().Param("subjectID").Return(verifierSubject).AnyTimes()
		requestCtx, userSession := user.CreateTestSession(context.Background(), verifierSubject)
		echoCtx.EXPECT().Request().Return((&http.Request{Host: "example.com"}).WithContext(requestCtx)).AnyTimes()
		echoCtx.EXPECT().NoContent(http.StatusForbidden)
		// redirectSession was created for holderSubjectID
		require.NoError(t, ctx.client.userRedirectStore().Put("token", redirectSession))
		// no credential may be issued (vcIssuer mock has no expectations)

		err := ctx.client.handleUserLanding(echoCtx)

		assert.NoError(t, err)
		assert.Empty(t, userSession.Wallet.Credentials)
		// token has been burned
		assert.ErrorIs(t, ctx.client.userRedirectStore().Get("token", new(RedirectSession)), storage.ErrNotFound)
	})
	t.Run("error - no token", func(t *testing.T) {
		ctx := newTestClient(t)
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("")
		echoCtx.EXPECT().NoContent(http.StatusForbidden)

		err := ctx.client.handleUserLanding(echoCtx)

		assert.NoError(t, err)
	})
	t.Run("error - token not found", func(t *testing.T) {
		ctx := newTestClient(t)
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().NoContent(http.StatusForbidden)

		err := ctx.client.handleUserLanding(echoCtx)

		assert.NoError(t, err)
	})
	t.Run("error - authorization request error", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcIssuer.EXPECT().Issue(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, t vc.VerifiableCredential, _ issuer.CredentialOptions) (*vc.VerifiableCredential, error) {
			// just return whatever template was given to avoid nil deref
			return &t, nil
		})
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().Param("subjectID").Return(holderSubjectID).AnyTimes()
		httpRequest := &http.Request{
			Host: "example.com",
		}
		requestCtx, _ := user.CreateTestSession(context.Background(), holderSubjectID)
		httpRequest = httpRequest.WithContext(requestCtx)
		echoCtx.EXPECT().Request().MinTimes(1).Return(httpRequest)
		store := ctx.client.storageEngine.GetSessionDatabase().GetStore(time.Second*5, "user", "redirect")
		err := store.Put("token", redirectSession)
		require.NoError(t, err)
		ctx.iamClient.EXPECT().AuthorizationServerMetadata(gomock.Any(), verifierURL.String()).Return(nil, assert.AnError)

		err = ctx.client.handleUserLanding(echoCtx)

		assert.ErrorIs(t, err, assert.AnError)
		// token has been burned
		assert.ErrorIs(t, store.Get("token", new(RedirectSession)), storage.ErrNotFound)
	})
	httpRequest := &http.Request{Host: "example.com"}
	session, _ := user.CreateTestSession(audit.TestContext(), holderSubjectID)
	httpRequest = httpRequest.WithContext(session)
	t.Run("error - missing authorization_endpoint", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcIssuer.EXPECT().Issue(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, t vc.VerifiableCredential, _ issuer.CredentialOptions) (*vc.VerifiableCredential, error) {
			// just return whatever template was given to avoid nil deref
			return &t, nil
		})
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().Param("subjectID").Return(holderSubjectID).AnyTimes()
		echoCtx.EXPECT().Request().MinTimes(1).Return(httpRequest)
		require.NoError(t, ctx.client.userRedirectStore().Put("token", redirectSession))
		ctx.iamClient.EXPECT().AuthorizationServerMetadata(gomock.Any(), verifierURL.String()).Return(&oauth.AuthorizationServerMetadata{
			AuthorizationEndpoint: "",
			TokenEndpoint:         "",
		}, nil)

		err := ctx.client.handleUserLanding(echoCtx)

		assert.EqualError(t, err, "no authorization_endpoint found for https://example.com/oauth2/verifier")
		// token has been burned
		assert.ErrorIs(t, ctx.client.userRedirectStore().Get("token", new(RedirectSession)), storage.ErrNotFound)
	})
	t.Run("error - missing authorization_endpoint", func(t *testing.T) {
		ctx := newTestClient(t)
		echoCtx := mock.NewMockContext(ctx.ctrl)
		echoCtx.EXPECT().QueryParam("token").Return("token")
		echoCtx.EXPECT().Param("subjectID").Return(holderSubjectID).AnyTimes()
		echoCtx.EXPECT().Request().MinTimes(1).Return(httpRequest)
		require.NoError(t, ctx.client.userRedirectStore().Put("token", redirectSession))
		ctx.iamClient.EXPECT().AuthorizationServerMetadata(gomock.Any(), verifierURL.String()).Return(&oauth.AuthorizationServerMetadata{
			AuthorizationEndpoint: "https://example.com/authorize",
			TokenEndpoint:         "",
		}, nil)

		err := ctx.client.handleUserLanding(echoCtx)

		assert.EqualError(t, err, "no token_endpoint found for https://example.com/oauth2/verifier")
		// token has been burned
		assert.ErrorIs(t, ctx.client.userRedirectStore().Get("token", new(RedirectSession)), storage.ErrNotFound)
	})
}

func TestWrapper_provisionUserSession(t *testing.T) {
	userA := UserDetails{Id: "a", Name: "Alice", Role: "Nurse"}
	userB := UserDetails{Id: "b", Name: "Bob", Role: "Doctor"}
	issueFn := func(_ context.Context, t vc.VerifiableCredential, _ issuer.CredentialOptions) (*vc.VerifiableCredential, error) {
		return &t, nil
	}
	t.Run("same user, no re-issuance", func(t *testing.T) {
		ctx := newTestClient(t)
		_, session := user.CreateTestSession(context.Background(), holderSubjectID)
		ctx.vcIssuer.EXPECT().Issue(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(issueFn).Times(1)

		require.NoError(t, ctx.client.provisionUserSession(context.Background(), session, userA))
		walletDID := session.Wallet.DID
		require.NoError(t, ctx.client.provisionUserSession(context.Background(), session, userA))

		require.Len(t, session.Wallet.Credentials, 1)
		assert.Equal(t, walletDID, session.Wallet.DID)
		assert.Equal(t, "a", session.Wallet.Credentials[0].CredentialSubject[0]["identifier"])
	})
	for _, other := range []UserDetails{userB, {Id: userA.Id, Name: "Other", Role: userA.Role}, {Id: userA.Id, Name: userA.Name, Role: "Other"}} {
		t.Run("different user ("+other.Id+"/"+other.Name+"/"+other.Role+"), credential re-issued", func(t *testing.T) {
			ctx := newTestClient(t)
			_, session := user.CreateTestSession(context.Background(), holderSubjectID)
			ctx.vcIssuer.EXPECT().Issue(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(issueFn).Times(2)

			require.NoError(t, ctx.client.provisionUserSession(context.Background(), session, userA))
			oldWalletDID := session.Wallet.DID
			require.NoError(t, ctx.client.provisionUserSession(context.Background(), session, other))

			require.Len(t, session.Wallet.Credentials, 1)
			subject := session.Wallet.Credentials[0].CredentialSubject[0]
			assert.Equal(t, other.Id, subject["identifier"])
			assert.Equal(t, other.Name, subject["name"])
			assert.Equal(t, other.Role, subject["roleName"])
			// session wallet has been reset: new key and DID
			assert.NotEqual(t, oldWalletDID, session.Wallet.DID)
			assert.Equal(t, session.Wallet.DID.String(), subject["id"])
		})
	}
}
