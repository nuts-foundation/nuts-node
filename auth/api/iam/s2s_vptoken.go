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
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/auth/oauth"
	"github.com/nuts-foundation/nuts-node/v6/policy"
	"github.com/nuts-foundation/nuts-node/v6/storage"
	"github.com/nuts-foundation/nuts-node/v6/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v6/vcr/pe"
)

// s2sMaxPresentationValidity defines the maximum validity of a presentation.
// This is to prevent replay attacks. The value is specified by Nuts RFC021, and excludes max. clock skew.
const s2sMaxPresentationValidity = 5 * time.Second

// s2sMaxClockSkew defines the maximum clock skew between nodes.
// The value is specified by Nuts RFC021.
const s2sMaxClockSkew = 5 * time.Second

// handleS2SAccessTokenRequest handles the /token request with vp_token bearer grant type, intended for service-to-service exchanges.
// It performs cheap checks first (parameter presence and validity, matching VCs to the presentation definition), then the more expensive ones (checking signatures).
func (r Wrapper) handleS2SAccessTokenRequest(ctx context.Context, clientID string, subject string, scope string, submissionJSON string, assertionJSON string) (HandleTokenRequestResponseObject, error) {
	pexEnvelope, err := pe.ParseEnvelope([]byte(assertionJSON))
	if err != nil {
		return nil, oauth.OAuth2Error{
			Code:        oauth.InvalidRequest,
			Description: "assertion parameter is invalid: " + err.Error(),
		}
	}
	submission, err := pe.ParsePresentationSubmission([]byte(submissionJSON))
	if err != nil {
		return nil, oauth.OAuth2Error{
			Code:        oauth.InvalidRequest,
			Description: fmt.Sprintf("invalid presentation submission: %s", err.Error()),
		}
	}

	var credentialSubjectID did.DID
	for _, presentation := range pexEnvelope.Presentations {
		if err := validateS2SPresentationMaxValidity(presentation); err != nil {
			return nil, err
		}
		if subjectDID, err := validatePresentationSigner(presentation, credentialSubjectID); err != nil {
			return nil, oauthError(oauth.InvalidRequest, err.Error())
		} else {
			credentialSubjectID = *subjectDID
		}
		if err := r.validatePresentationAudience(presentation, subject); err != nil {
			return nil, err
		}
	}
	credentialProfile, err := r.findCredentialProfile(ctx, scope)
	if err != nil {
		return nil, err
	}
	granter, err := policy.NewScopeGranter(credentialProfile, r.policyBackend.ScopeEvaluator)
	if err != nil {
		return nil, err
	}
	// The credential profile must define an organization presentation definition, and every presentation definition
	// it defines must be fulfilled before a token is issued.
	// Note: the S2S flow takes a single presentation submission, so profiles that also define a user or service_provider
	//       presentation definition can't be served by it. When server-side support for the service_provider VP
	//       (see auth.experimental.jwtbearerclient) is added, this check stays valid: that VP would fulfill its definition.
	// TODO: the service_provider presentation definition is experimental and might be changed or removed in the near future
	//       (see #4080). Revisit whether it should be required here when that is decided.
	if _, ok := credentialProfile.WalletOwnerMapping[pe.WalletOwnerOrganization]; !ok {
		return nil, oauthError(oauth.InvalidScope, "no organization presentation definition for requested scope")
	}
	pexConsumer := newPEXConsumer(credentialProfile.WalletOwnerMapping)
	if err := pexConsumer.fulfill(*submission, *pexEnvelope); err != nil {
		return nil, oauthError(oauth.InvalidRequest, err.Error())
	}
	if unfulfilled := pexConsumer.unfulfilled(); len(unfulfilled) > 0 {
		return nil, oauthError(oauth.InvalidRequest, "not all required presentation definitions are fulfilled, missing: "+strings.Join(unfulfilled, ", "))
	}

	for _, presentation := range pexEnvelope.Presentations {
		if err := r.validateS2SPresentationNonce(presentation); err != nil {
			return nil, err
		}
	}

	// Parse optional DPoP header
	httpRequest := ctx.Value(httpRequestContextKey{}).(*http.Request)
	dpopProof, err := dpopFromRequest(*httpRequest)
	if err != nil {
		return nil, err
	}

	// Check signatures of VP and VCs. Trust should be established by the Presentation Definition.
	for _, presentation := range pexEnvelope.Presentations {
		_, err = r.vcr.Verifier().VerifyVP(presentation, true, true, nil)
		if err != nil {
			return nil, oauth.OAuth2Error{
				Code:          oauth.InvalidRequest,
				Description:   verificationErrorDescription(err),
				InternalError: err,
			}
		}
	}

	// Compute granted scopes based on scope policy. Never pass through the raw input scope
	// directly — always derive granted scopes from the policy decision.
	credentialMap, err := pexConsumer.credentialMap()
	if err != nil {
		return nil, oauth.OAuth2Error{
			Code:          oauth.ServerError,
			Description:   "failed to extract credentials for scope evaluation",
			InternalError: err,
		}
	}
	claims, err := resolveInputDescriptorValues(pexConsumer.RequiredPresentationDefinitions, credentialMap)
	if err != nil {
		return nil, err
	}
	grantedScope, err := granter.Grant(ctx, policy.GrantInput{
		SubjectDID:         credentialSubjectID,
		PresentationClaims: claims,
	})
	if err != nil {
		return nil, err
	}

	// All OK, allow access
	issuerURL := r.subjectToBaseURL(subject)
	response, err := r.createAccessToken(issuerURL.String(), clientID, time.Now(), grantedScope, *pexConsumer, dpopProof)
	if err != nil {
		return nil, err
	}
	return HandleTokenRequest200JSONResponse(*response), nil
}

func resolveInputDescriptorValues(presentationDefinitions pe.WalletOwnerMapping, credentialMap map[string]vc.VerifiableCredential) (map[string]any, error) {
	fieldsMap := make(map[string]any)
	for _, definition := range presentationDefinitions {
		currFields, err := definition.ResolveConstraintsFields(credentialMap)
		if errors.Is(err, pe.ErrConflictingFieldValues) {
			// The presented credentials give one field id different values: the presentation is invalid,
			// which is an error of the party that presented it.
			return nil, oauth.OAuth2Error{
				Code:          oauth.InvalidRequest,
				Description:   err.Error(),
				InternalError: err,
			}
		}
		if err != nil {
			return nil, oauth.OAuth2Error{
				Code:          oauth.ServerError,
				Description:   "unable to resolve Presentation Definition Constraints Fields",
				InternalError: err,
			}
		}
		for k, v := range currFields {
			if _, exists := fieldsMap[k]; exists {
				// Should be prevented by Presentation Definition author,
				// but still check this for security reasons.
				return nil, oauth.OAuth2Error{
					Code:        oauth.ServerError,
					Description: "duplicate mapped field in Presentation Definitions",
				}
			}
			fieldsMap[k] = v
		}
	}
	return fieldsMap, nil
}

// validateS2SPresentationMaxValidity checks that the presentation is valid for a reasonable amount of time.
func validateS2SPresentationMaxValidity(presentation vc.VerifiablePresentation) error {
	created := credential.PresentationIssuanceDate(presentation)
	expires := credential.PresentationExpirationDate(presentation)
	if created == nil || expires == nil {
		return oauth.OAuth2Error{
			Code:        oauth.InvalidRequest,
			Description: "presentation is missing creation or expiration date",
		}
	}
	if expires.Sub(*created) > s2sMaxPresentationValidity {
		return oauth.OAuth2Error{
			Code:        oauth.InvalidRequest,
			Description: fmt.Sprintf("presentation is valid for too long (max %s)", s2sMaxPresentationValidity),
		}
	}
	return nil
}

// validateS2SPresentationNonce checks if the nonce has been used before; 'nonce' claim for JWTs or LDProof's 'nonce' for JSON-LD.
func (r Wrapper) validateS2SPresentationNonce(presentation vc.VerifiablePresentation) error {
	nonce, err := extractNonce(presentation)
	if nonce == "" {
		return oauth.OAuth2Error{
			Code:          oauth.InvalidRequest,
			InternalError: err,
			Description:   "presentation has invalid/missing nonce",
		}
	}
	nonceError := r.s2sNonceStore().Get(nonce, new(bool))
	if nonceError != nil && errors.Is(nonceError, storage.ErrNotFound) {
		// this is OK, nonce has not been used before
		nonceError = nil
	} else if nonceError == nil {
		// no store error: value was retrieved from store, meaning the nonce has been used before
		nonceError = oauth.OAuth2Error{
			Code:        oauth.InvalidRequest,
			Description: "presentation nonce has already been used",
		}
	}
	// Other error occurred. Keep error to report after storing nonce.

	// Regardless the result of the nonce checking, the nonce of the VP must not be used again.
	// So always store the nonce.
	if err := r.s2sNonceStore().Put(nonce, true); err != nil {
		nonceError = errors.Join(fmt.Errorf("unable to store nonce: %w", err), nonceError)
	}
	return nonceError
}

// extractNonce extracts the nonce from the presentation.
// it uses the nonce from the JWT if available, otherwise it uses the nonce from the LD proof.
// returns empty string when no nonce is found.
func extractNonce(presentation vc.VerifiablePresentation) (string, error) {
	var nonce string
	switch presentation.Format() {
	case vc.JWTPresentationProofFormat:
		_ = presentation.JWT().Get("nonce", &nonce)
	case vc.JSONLDPresentationProofFormat:
		proof, err := credential.ParseLDProof(presentation)
		if err != nil {
			return "", err
		}
		if proof.Nonce != nil && *proof.Nonce != "" {
			nonce = *proof.Nonce
		}
	}
	return nonce, nil
}

// s2sNonceKey is used in the s2sNonceStore
var s2sNonceKey = []string{"s2s", "nonce"}

// s2sNonceStore is used by the authorization server for replay prevention by keeping track of used nonces in the s2s flow.
// A presentation is accepted from (created - clock skew) until (expires + clock skew), so nonces are kept for
// the max. presentation validity plus twice the max. clock skew (the verifier applies the same 5s skew to VP validity).
func (r Wrapper) s2sNonceStore() storage.SessionStore {
	return r.storageEngine.GetSessionDatabase().GetStore(s2sMaxPresentationValidity+2*s2sMaxClockSkew, s2sNonceKey...)
}
