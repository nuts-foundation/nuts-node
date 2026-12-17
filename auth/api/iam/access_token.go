/*
 * Copyright (C) 2024 Nuts community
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
	stdCrypto "crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nuts-foundation/nuts-node/v6/auth/oauth"
	"github.com/nuts-foundation/nuts-node/v6/core/to"
	"github.com/nuts-foundation/nuts-node/v6/crypto"
	"time"

	"github.com/nuts-foundation/nuts-node/v6/crypto/dpop"
	"github.com/nuts-foundation/nuts-node/v6/vcr/pe"
)

type AccessToken struct {
	// DPoP is the proof-of-possession of the key for the DID of the entity requesting the access token.
	DPoP *dpop.DPoP `json:"dpop"`
	// DPoPThumbprint is the base64url encoded SHA-256 thumbprint of the key in DPoP, which the access token is bound to.
	// It is empty for access tokens that were issued by a version that did not store it, use dpopThumbprint() instead.
	DPoPThumbprint string `json:"dpop_jkt,omitempty"`
	// Token is the access token
	Token string `json:"token"`
	// Issuer and Subject of a token are always the same.
	Issuer string `json:"issuer"`
	// TODO: should client_id be extracted to the PDPMap using the presentation definition?
	// ClientId is the DID of the entity requesting the access token. The Client needs to proof its id through proof-of-possession of the key for the DID.
	ClientId string `json:"client_id"`
	// IssuedAt is the time the token is issued
	IssuedAt time.Time `json:"issued_at"`
	// Expiration is the time the token expires
	Expiration time.Time `json:"expiration"`
	// Scope the token grants access to. Not necessarily the same as the requested scope
	Scope string `json:"scope"`
	// InputDescriptorConstraintIdMap maps the ID field of a PresentationDefinition input descriptor constraint to the value provided in the VPToken for the constraint.
	// The Policy Decision Point can use this map to make decisions without having to deal with PEX/VCs/VPs/SignatureValidation
	InputDescriptorConstraintIdMap map[string]any `json:"inputdescriptor_constraint_id_map,omitempty"`

	// additional fields to support unforeseen policy decision requirements

	// VPToken contains the VPs provided in the 'assertion' field of the s2s AT request.
	VPToken []VerifiablePresentation `json:"vp_token,omitempty"`
	// PresentationSubmissions as provided in by the wallet to fulfill the required Presentation Definition(s).
	PresentationSubmissions map[string]pe.PresentationSubmission `json:"presentation_submissions,omitempty"`
	// PresentationDefinitions that were required by the verifier to fulfill the request.
	PresentationDefinitions pe.WalletOwnerMapping `json:"presentation_definitions,omitempty"`
}

// dpopThumbprint returns the thumbprint of the DPoP key the access token is bound to, or an empty string if it's not bound to a key.
func (t AccessToken) dpopThumbprint() (string, error) {
	if t.DPoPThumbprint != "" || t.DPoP == nil {
		return t.DPoPThumbprint, nil
	}
	key, ok := t.DPoP.Headers.JWK()
	if !ok {
		return "", errors.New("DPoP header is missing the jwk")
	}
	thumbprint, err := key.Thumbprint(stdCrypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint), nil
}

// accessTokenWithoutPresentations is an AccessToken that skips the presentations and the accompanying definitions and submissions
// when unmarshalling it from JSON. These are expensive to parse, and not always needed.
// The same goes for the DPoP proof, since parsing it verifies its signature. It's only parsed if DPoPThumbprint is not set.
type accessTokenWithoutPresentations AccessToken

func (t *accessTokenWithoutPresentations) UnmarshalJSON(data []byte) error {
	type alias accessTokenWithoutPresentations
	// fields of the outer struct take precedence over those of the embedded struct
	target := struct {
		*alias
		VPToken                 skipJSON        `json:"vp_token"`
		PresentationSubmissions skipJSON        `json:"presentation_submissions"`
		PresentationDefinitions skipJSON        `json:"presentation_definitions"`
		DPoP                    json.RawMessage `json:"dpop"`
	}{alias: (*alias)(t)}
	if err := json.Unmarshal(data, &target); err != nil {
		return err
	}
	if t.DPoPThumbprint != "" || len(target.DPoP) == 0 {
		return nil
	}
	return json.Unmarshal(target.DPoP, &t.DPoP)
}

// skipJSON ignores the JSON value it is unmarshalled from.
type skipJSON struct{}

func (skipJSON) UnmarshalJSON([]byte) error {
	return nil
}

// createAccessToken is used in both the s2s and openid4vp flows
func (r Wrapper) createAccessToken(issuerURL string, clientID string, issueTime time.Time, scope string, pexState PEXConsumer, dpopToken *dpop.DPoP) (*oauth.TokenResponse, error) {
	credentialMap, err := pexState.credentialMap()
	if err != nil {
		return nil, err
	}
	fieldsMap, err := resolveInputDescriptorValues(pexState.RequiredPresentationDefinitions, credentialMap)
	if err != nil {
		return nil, err
	}

	accessToken := AccessToken{
		DPoP:                           dpopToken,
		Token:                          crypto.GenerateNonce(),
		Issuer:                         issuerURL,
		IssuedAt:                       issueTime,
		ClientId:                       clientID,
		Expiration:                     issueTime.Add(accessTokenValidity),
		Scope:                          scope,
		PresentationSubmissions:        pexState.Submissions,
		PresentationDefinitions:        pexState.RequiredPresentationDefinitions,
		InputDescriptorConstraintIdMap: fieldsMap,
	}
	if accessToken.DPoPThumbprint, err = accessToken.dpopThumbprint(); err != nil {
		return nil, err
	}
	for _, envelope := range pexState.SubmittedEnvelopes {
		accessToken.VPToken = append(accessToken.VPToken, envelope.Presentations...)
	}

	err = r.accessTokenServerStore().Put(accessToken.Token, accessToken)
	if err != nil {
		return nil, fmt.Errorf("unable to store access token: %w", err)
	}
	expiresIn := int(accessTokenValidity.Seconds())
	tokenResponse := oauth.TokenResponse{
		AccessToken: accessToken.Token,
		ExpiresIn:   &expiresIn,
		Scope:       &scope,
		TokenType:   AccessTokenTypeBearer,
	}
	if dpopToken != nil {
		tokenResponse.TokenType = AccessTokenTypeDPoP
		tokenResponse.DPoPKid = to.Ptr(dpopToken.Kid)
	}
	return &tokenResponse, nil
}
