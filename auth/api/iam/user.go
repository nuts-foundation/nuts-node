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
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/auth/log"
	"github.com/nuts-foundation/nuts-node/v6/auth/oauth"
	"github.com/nuts-foundation/nuts-node/v6/crypto"
	"github.com/nuts-foundation/nuts-node/v6/http/user"
	"github.com/nuts-foundation/nuts-node/v6/storage"
	"github.com/nuts-foundation/nuts-node/v6/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v6/vcr/issuer"
)

const (
	// oAuthFlowTimeout is the timeout for the oauth flow.
	// The maximum time between the initial authorize request and the final token request.
	// Used for back-end (service-to-service) flows, which complete quickly without user interaction.
	// This is too short for interactive flows; use oauthFrontendFlowTimeout for those.
	oAuthFlowTimeout = time.Minute
	// oauthFrontendFlowTimeout is the timeout for interactive OAuth authorization-code flows that
	// involve a user logging in at an external Authorization Server (e.g. OpenID4VCI auth-code,
	// OpenID4VP user login). The TTL has to cover the entire interactive round-trip: redirect to the
	// external IdP, the user authenticating (password, MFA, consent) and the redirect back to the callback.
	oauthFrontendFlowTimeout = 5 * time.Minute
	// userRedirectTimeout is the timeout for the user redirect session.
	// This is the maximum time between the creation of the redirect for the user and the actual GET request to the user/wallet page.
	userRedirectTimeout = time.Second * 5
)

var oauthClientStateKey = []string{"oauth", "client_state"}
var oauthCodeKey = []string{"oauth", "code"}
var userRedirectSessionKey = []string{"user", "redirect"}

// handleUserLanding is the handler for the landing page of the user.
// It renders the page with the correct context based on the token.
func (r Wrapper) handleUserLanding(echoCtx echo.Context) error {
	// todo: user authentication is currently not implemented, user consent is not implemented
	// This means that this handler succeeds if the token is valid
	// It only checks for an existing RequestAccessTokenRequestObject in the store
	// It does not (yet) check for user consent or the existence of a user wallet
	// If present it will return a redirect to the remote authorization server

	if !r.auth.AuthorizationEndpointEnabled() {
		return oauth.OAuth2Error{
			Code:        oauth.InvalidRequest,
			Description: "authorization endpoint is disabled",
		}
	}

	// extract token from query parameters
	token := echoCtx.QueryParam("token")
	if token == "" {
		log.Logger().Debug("missing token")
		return echoCtx.NoContent(http.StatusForbidden)
	}

	// extract request from store
	redirectSession := RedirectSession{}
	err := r.userRedirectStore().GetAndDelete(token, &redirectSession)
	if err != nil {
		log.Logger().Debug("token not found in store")
		return echoCtx.NoContent(http.StatusForbidden)
	}
	// the token must have been created for the subject the user lands on
	if echoCtx.Param("subjectID") != redirectSession.SubjectID {
		log.Logger().Debug("token was created for another subject")
		return echoCtx.NoContent(http.StatusForbidden)
	}
	accessTokenRequest := redirectSession.AccessTokenRequest
	authServerURL := accessTokenRequest.Body.AuthorizationServer

	// Make sure there's a user session, loaded with NutsEmployeeCredential
	userSession, err := user.GetSession(echoCtx.Request().Context())
	if err != nil {
		return err
	}
	if err := r.provisionUserSession(echoCtx.Request().Context(), userSession, *redirectSession.AccessTokenRequest.Body.PreauthorizedUser); err != nil {
		return fmt.Errorf("couldn't provision user session: %w", err)
	}

	// use DPoP or not
	useDPoP := true
	if redirectSession.AccessTokenRequest.Body.TokenType != nil && strings.EqualFold(string(*redirectSession.AccessTokenRequest.Body.TokenType), AccessTokenTypeBearer) {
		useDPoP = false
	}

	// get AS metadata
	metadata, err := r.auth.IAMClient().AuthorizationServerMetadata(echoCtx.Request().Context(), authServerURL)
	if err != nil {
		return fmt.Errorf("failed to retrieve remote OAuth Authorization Server metadata: %w", err)
	}
	if len(metadata.AuthorizationEndpoint) == 0 {
		return fmt.Errorf("no authorization_endpoint found for %s", authServerURL)
	}
	if len(metadata.TokenEndpoint) == 0 {
		return fmt.Errorf("no token_endpoint found for %s", authServerURL)
	}

	// create oauthSession with userID from request
	// generate new sessionID and clientState with crypto.GenerateNonce()
	oauthSession := OAuthSession{
		AuthorizationServerMetadata: metadata,
		ClientFlow:                  accessTokenRequestClientFlow,
		ClientState:                 crypto.GenerateNonce(),
		OwnSubject:                  &redirectSession.SubjectID,
		PKCEParams:                  generatePKCEParams(),
		RedirectURI:                 accessTokenRequest.Body.RedirectUri,
		SessionID:                   redirectSession.SessionID,
		UseDPoP:                     useDPoP,
		IssuerURL:                   authServerURL,
		TokenEndpoint:               metadata.TokenEndpoint,
	}
	// store user session in session store under sessionID and clientState
	err = r.oauthClientStateStore().Put(oauthSession.ClientState, oauthSession, storage.WithTTL(oauthFrontendFlowTimeout))
	if err != nil {
		return err
	}

	modifier := func(values map[string]string) {
		values[oauth.CodeChallengeParam] = oauthSession.PKCEParams.Challenge
		values[oauth.CodeChallengeMethodParam] = oauthSession.PKCEParams.ChallengeMethod
		values[oauth.RedirectURIParam] = r.callbackURL().String()
		values[oauth.ResponseTypeParam] = oauth.CodeResponseType
		values[oauth.StateParam] = oauthSession.ClientState
		values[oauth.ScopeParam] = accessTokenRequest.Body.Scope
	}
	redirectURL, err := r.createAuthorizationRequest(echoCtx.Request().Context(), redirectSession.SubjectID, *metadata, modifier)
	if err != nil {
		return err
	}
	return echoCtx.Redirect(http.StatusFound, redirectURL.String())
}

// userRedirectStore is used to store a short-lived RedirectSession that persist state between the RequestUserAccessToken
// call and the redirect back to this node to initiate the actual authorization request. Burn on use.
func (r Wrapper) userRedirectStore() storage.SessionStore {
	return r.storageEngine.GetSessionDatabase().GetStore(userRedirectTimeout, userRedirectSessionKey...)
}

// oauthClientStateStore is used tot store the client's OAuthSession
func (r Wrapper) oauthClientStateStore() storage.SessionStore {
	return r.storageEngine.GetSessionDatabase().GetStore(oAuthFlowTimeout, oauthClientStateKey...)
}

func (r Wrapper) provisionUserSession(ctx context.Context, session *user.Session, preAuthorizedUser UserDetails) error {
	if len(session.Wallet.Credentials) > 0 {
		if sessionCredentialsMatchUser(session.Wallet.Credentials, preAuthorizedUser) {
			// already provisioned for this user
			return nil
		}
		// Session was provisioned for another user: start with a fresh session wallet,
		// so no credentials or keys of the previous user are kept.
		if err := session.ResetWallet(); err != nil {
			return err
		}
	}
	employerDIDs, err := r.subjectManager.ListDIDs(ctx, session.SubjectID)
	if err != nil {
		return err
	}
	for _, employerDID := range employerDIDs {
		employeeCredential, err := r.issueEmployeeCredential(ctx, *session, preAuthorizedUser, employerDID.URI())
		if err != nil {
			return err
		}
		session.Wallet.Credentials = append(session.Wallet.Credentials, *employeeCredential)
	}
	return session.Save()
}

// sessionCredentialsMatchUser returns true if all credentials in the session wallet were issued for the given user.
func sessionCredentialsMatchUser(credentials []vc.VerifiableCredential, userDetails UserDetails) bool {
	for _, cred := range credentials {
		if len(cred.CredentialSubject) != 1 {
			return false
		}
		subject := cred.CredentialSubject[0]
		identifier, _ := subject["identifier"].(string)
		name, _ := subject["name"].(string)
		role, _ := subject["roleName"].(string)
		if identifier != userDetails.Id || name != userDetails.Name || role != userDetails.Role {
			return false
		}
	}
	return true
}

func (r Wrapper) issueEmployeeCredential(ctx context.Context, session user.Session, userDetails UserDetails, issuerDID ssi.URI) (*vc.VerifiableCredential, error) {
	issuanceDate := time.Now()
	expirationDate := session.ExpiresAt
	template := vc.VerifiableCredential{
		Context:        []ssi.URI{credential.NutsV1ContextURI},
		Type:           []ssi.URI{ssi.MustParseURI("NutsEmployeeCredential")},
		Issuer:         issuerDID,
		IssuanceDate:   issuanceDate,
		ExpirationDate: &expirationDate,
		CredentialSubject: []map[string]any{
			{
				"id":         session.Wallet.DID.String(),
				"identifier": userDetails.Id,
				"name":       userDetails.Name,
				"roleName":   userDetails.Role,
			},
		},
	}
	employeeCredential, err := r.vcr.Issuer().Issue(ctx, template, issuer.CredentialOptions{
		Format:                   vc.JWTCredentialProofFormat,
		Publish:                  false,
		Public:                   false,
		WithStatusListRevocation: false,
	})
	if err != nil {
		return nil, fmt.Errorf("issue NutsEmployeeCredential: %w", err)
	}
	return employeeCredential, nil
}
