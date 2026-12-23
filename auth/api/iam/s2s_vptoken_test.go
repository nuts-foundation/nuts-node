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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/nuts-foundation/nuts-node/v6/auth/oauth"
	"github.com/nuts-foundation/nuts-node/v6/core/to"
	"github.com/nuts-foundation/nuts-node/v6/policy"
	"github.com/nuts-foundation/nuts-node/v6/storage"
	"go.uber.org/mock/gomock"
	"net/http"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwt"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/jsonld"
	"github.com/nuts-foundation/nuts-node/v6/vcr/pe"
	"github.com/nuts-foundation/nuts-node/v6/vcr/signature/proof"
	"github.com/nuts-foundation/nuts-node/v6/vcr/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWrapper_handleS2SAccessTokenRequest(t *testing.T) {
	const requestedScope = "example-scope"
	// Create issuer DID document and keys
	keyPair, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerDIDDocument := did.Document{
		ID: issuerDID,
	}
	keyID := did.DIDURL{DID: issuerDID}
	keyID.Fragment = "1"
	verificationMethod, err := did.NewVerificationMethod(keyID, ssi.JsonWebKey2020, issuerDID, keyPair.Public())
	require.NoError(t, err)
	issuerDIDDocument.AddAssertionMethod(verificationMethod)

	var presentationDefinition pe.PresentationDefinition
	require.NoError(t, json.Unmarshal([]byte(`
{
	"format": {
		"ldp_vc": {
			"proof_type": [
				"JsonWebSignature2020"
			]
		}
	},
	"input_descriptors": [
		{
			"id": "1",
			"constraints": {
				"fields": [
					{
						"path": [
							"$.type"
						],
						"filter": {
				  			"type": "string",
				  			"const": "NutsOrganizationCredential"
						}
			  		}
				]
		  	}
		}
	]
}`), &presentationDefinition))

	walletOwnerMapping := pe.WalletOwnerMapping{pe.WalletOwnerOrganization: presentationDefinition}
	var submission pe.PresentationSubmission
	require.NoError(t, json.Unmarshal([]byte(`
{
  "descriptor_map": [
    {
      "id": "1",
      "path": "$.verifiableCredential",
      "format": "ldp_vc"
    }
  ]
}`), &submission))
	submissionJSONBytes, _ := json.Marshal(submission)
	submissionJSON := string(submissionJSONBytes)
	verifiableCredential := test.ValidNutsOrganizationCredential(t)
	subjectDID, _ := verifiableCredential.SubjectDID()
	proofVisitor := test.LDProofVisitor(func(proof *proof.LDProof) {
		proof.Domain = &issuerClientID
	})
	presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, verifiableCredential)
	dpopHeader, _, _ := newSignedTestDPoP()
	httpRequest := &http.Request{
		Header: http.Header{
			"Dpop": []string{dpopHeader.String()},
		},
	}
	contextWithValue := context.WithValue(context.Background(), httpRequestContextKey{}, httpRequest)
	clientID := "https://example.com/oauth2/holder"
	t.Run("JSON-LD VP", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(presentation, true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		require.NoError(t, err)
		require.IsType(t, HandleTokenRequest200JSONResponse{}, resp)
		tokenResponse := TokenResponse(resp.(HandleTokenRequest200JSONResponse))
		assert.Equal(t, "DPoP", tokenResponse.TokenType)
		assert.Equal(t, requestedScope, *tokenResponse.Scope)
		assert.Equal(t, int(accessTokenValidity.Seconds()), *tokenResponse.ExpiresIn)
		assert.NotEmpty(t, tokenResponse.AccessToken)
	})
	t.Run("all presentation definitions of the credential profile must be fulfilled", func(t *testing.T) {
		orgDefinition := presentationDefinition
		orgDefinition.Id = "org-pd"
		userDefinition := presentationDefinition
		userDefinition.Id = "user-pd"
		orgAndUser := pe.WalletOwnerMapping{
			pe.WalletOwnerOrganization: orgDefinition,
			pe.WalletOwnerUser:         userDefinition,
		}
		submissionFor := func(definitionID string) string {
			s := submission
			s.DefinitionId = definitionID
			data, _ := json.Marshal(s)
			return string(data)
		}
		profile := func(mapping pe.WalletOwnerMapping) *policy.CredentialProfileMatch {
			return &policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: mapping, ScopePolicy: policy.ScopePolicyProfileOnly}
		}
		t.Run("ok - organization only profile, organization submission", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.vcVerifier.EXPECT().VerifyVP(presentation, true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(profile(pe.WalletOwnerMapping{pe.WalletOwnerOrganization: orgDefinition}), nil)

			resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionFor("org-pd"), presentation.Raw())

			require.NoError(t, err)
			require.IsType(t, HandleTokenRequest200JSONResponse{}, resp)
		})
		t.Run("organization and user profile, organization submission only", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(presentation.VerifiableCredential, nil).AnyTimes()
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(profile(orgAndUser), nil)

			resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionFor("org-pd"), presentation.Raw())

			assert.EqualError(t, err, "invalid_request - not all required presentation definitions are fulfilled, missing: user-pd")
			assert.Nil(t, resp)
		})
		t.Run("organization and user profile, user submission only", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(presentation.VerifiableCredential, nil).AnyTimes()
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(profile(orgAndUser), nil)

			resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionFor("user-pd"), presentation.Raw())

			assert.EqualError(t, err, "invalid_request - not all required presentation definitions are fulfilled, missing: org-pd")
			assert.Nil(t, resp)
		})
		t.Run("credential profile without organization presentation definition", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(presentation.VerifiableCredential, nil).AnyTimes()
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(profile(pe.WalletOwnerMapping{pe.WalletOwnerUser: userDefinition}), nil)

			resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionFor("user-pd"), presentation.Raw())

			assert.EqualError(t, err, "invalid_scope - no organization presentation definition for requested scope")
			assert.Nil(t, resp)
		})
	})
	t.Run("missing presentation expiry date", func(t *testing.T) {
		ctx := newTestClient(t)
		presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
			require.NoError(t, token.Remove(jwt.ExpirationKey))
		}, verifiableCredential)

		_, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		require.EqualError(t, err, "invalid_request - presentation is missing creation or expiration date")
	})
	t.Run("missing presentation not before date", func(t *testing.T) {
		ctx := newTestClient(t)
		presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
			require.NoError(t, token.Remove(jwt.NotBeforeKey))
		}, verifiableCredential)

		_, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		require.EqualError(t, err, "invalid_request - presentation is missing creation or expiration date")
	})
	t.Run("missing presentation valid for too long", func(t *testing.T) {
		ctx := newTestClient(t)
		presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
			require.NoError(t, token.Set(jwt.ExpirationKey, time.Now().Add(time.Hour)))
		}, verifiableCredential)

		_, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		require.EqualError(t, err, "invalid_request - presentation is valid for too long (max 5s)")
	})
	t.Run("JWT VP", func(t *testing.T) {
		ctx := newTestClient(t)
		presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
			require.NoError(t, token.Set(jwt.AudienceKey, issuerClientID))
		}, verifiableCredential)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)
		ctx.vcVerifier.EXPECT().VerifyVP(presentation, true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		require.NoError(t, err)
		require.IsType(t, HandleTokenRequest200JSONResponse{}, resp)
		tokenResponse := TokenResponse(resp.(HandleTokenRequest200JSONResponse))
		assert.Equal(t, "DPoP", tokenResponse.TokenType)
		assert.Equal(t, requestedScope, *tokenResponse.Scope)
		assert.Equal(t, int(accessTokenValidity.Seconds()), *tokenResponse.ExpiresIn)
		assert.NotEmpty(t, tokenResponse.AccessToken)
	})
	t.Run("VP is not valid JSON", func(t *testing.T) {
		ctx := newTestClient(t)
		resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, "[true, false]")

		assert.EqualError(t, err, "invalid_request - assertion parameter is invalid: unable to parse PEX envelope as verifiable presentation: jwt.Parse: failed to parse token: unknown payload type (payload is not JWT?)")
		assert.Nil(t, resp)
	})
	t.Run("not all VPs have the same credential subject ID", func(t *testing.T) {
		ctx := newTestClient(t)

		secondSubjectID := did.MustParseDID("did:web:example.com:other")
		secondPresentation := test.CreateJSONLDPresentation(t, secondSubjectID, proofVisitor, test.JWTNutsOrganizationCredential(t, secondSubjectID))
		assertionJSON, _ := json.Marshal([]VerifiablePresentation{presentation, secondPresentation})

		resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, string(assertionJSON))
		assert.EqualError(t, err, "invalid_request - not all presentations have the same credential subject ID")
		assert.Nil(t, resp)
	})
	t.Run("nonce", func(t *testing.T) {
		t.Run("replay attack (nonce is reused)", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.vcVerifier.EXPECT().VerifyVP(presentation, true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil).Times(2)

			_, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())
			require.NoError(t, err)

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())
			assert.EqualError(t, err, "invalid_request - presentation nonce has already been used")
			assert.Nil(t, resp)
		})
		t.Run("JSON-LD VP is missing nonce", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)
			proofVisitor := test.LDProofVisitor(func(proof *proof.LDProof) {
				proof.Domain = &issuerClientID
				proof.Nonce = nil
			})
			presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, verifiableCredential)

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())
			assert.EqualError(t, err, "invalid_request - presentation has invalid/missing nonce")
			assert.Nil(t, resp)
		})
		t.Run("JSON-LD VP has empty nonce", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)
			proofVisitor := test.LDProofVisitor(func(proof *proof.LDProof) {
				proof.Domain = &issuerClientID
				proof.Nonce = new(string)
			})
			presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, verifiableCredential)

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())
			assert.EqualError(t, err, "invalid_request - presentation has invalid/missing nonce")
			assert.Nil(t, resp)
		})
		t.Run("JWT VP is missing nonce", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)
			presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
				_ = token.Set(jwt.AudienceKey, issuerClientID)
				_ = token.Remove("nonce")
			}, verifiableCredential)

			_, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

			require.EqualError(t, err, "invalid_request - presentation has invalid/missing nonce")
		})
		t.Run("JWT VP has empty nonce", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)
			presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
				_ = token.Set(jwt.AudienceKey, issuerClientID)
				_ = token.Set("nonce", "")
			}, verifiableCredential)

			_, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

			require.EqualError(t, err, "invalid_request - presentation has invalid/missing nonce")
		})
		t.Run("JWT VP nonce is not a string", func(t *testing.T) {
			ctx := newTestClient(t)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)
			presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
				_ = token.Set(jwt.AudienceKey, issuerClientID)
				_ = token.Set("nonce", true)
			}, verifiableCredential)

			_, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

			require.EqualError(t, err, "invalid_request - presentation has invalid/missing nonce")
		})
	})
	t.Run("audience", func(t *testing.T) {
		t.Run("missing", func(t *testing.T) {
			ctx := newTestClient(t)
			presentation, _ := test.CreateJWTPresentation(t, *subjectDID, nil, verifiableCredential)

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

			assert.EqualError(t, err, "invalid_request - expected: https://example.com/oauth2/issuer, got: [] - presentation audience/domain is missing or does not match")
			assert.Nil(t, resp)
		})
		t.Run("not matching", func(t *testing.T) {
			ctx := newTestClient(t)
			presentation, _ := test.CreateJWTPresentation(t, *subjectDID, func(token jwt.Token) {
				require.NoError(t, token.Set(jwt.AudienceKey, "did:example:other"))
			}, verifiableCredential)

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

			assert.EqualError(t, err, "invalid_request - expected: https://example.com/oauth2/issuer, got: [did:example:other] - presentation audience/domain is missing or does not match")
			assert.Nil(t, resp)
		})
	})
	t.Run("VP verification fails", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(presentation, true, true, gomock.Any()).Return(nil, errors.New("invalid"))
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		assert.EqualError(t, err, "invalid_request - invalid - presentation(s) or credential(s) verification failed")
		assert.Nil(t, resp)
	})
	t.Run("proof of ownership", func(t *testing.T) {
		t.Run("VC without credentialSubject.id", func(t *testing.T) {
			ctx := newTestClient(t)
			presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, vc.VerifiableCredential{
				CredentialSubject: []map[string]any{{}},
			})

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

			assert.EqualError(t, err, `invalid_request - unable to get subject DID from VC: credential subjects have no ID`)
			assert.Nil(t, resp)
		})
		t.Run("signing key is not owned by credentialSubject.id", func(t *testing.T) {
			ctx := newTestClient(t)
			invalidProof := presentation.Proof[0].(map[string]interface{})
			invalidProof["verificationMethod"] = "did:example:other#1"
			verifiablePresentation := vc.VerifiablePresentation{
				VerifiableCredential: []vc.VerifiableCredential{verifiableCredential},
				Proof:                []interface{}{invalidProof},
			}
			verifiablePresentationJSON, _ := verifiablePresentation.MarshalJSON()

			resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, string(verifiablePresentationJSON))

			assert.EqualError(t, err, `invalid_request - presentation signer is not credential subject`)
			assert.Nil(t, resp)
		})
	})
	t.Run("submission is not valid JSON", func(t *testing.T) {
		ctx := newTestClient(t)

		resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, "not-a-valid-submission", presentation.Raw())

		assert.EqualError(t, err, `invalid_request - invalid presentation submission: invalid character 'o' in literal null (expecting 'u')`)
		assert.Nil(t, resp)
	})
	t.Run("unsupported scope", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "everything").Return(nil, policy.ErrNotFound)

		resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, "everything", submissionJSON, presentation.Raw())

		assert.EqualError(t, err, `invalid_scope - not found - unsupported scope (everything) for presentation exchange: not found`)
		assert.Nil(t, resp)
	})
	t.Run("re-evaluation of presentation definition yields different credentials", func(t *testing.T) {
		// This indicates the client presented credentials that don't actually match the presentation definition,
		// which could indicate a malicious client.
		otherVerifiableCredential := vc.VerifiableCredential{
			CredentialSubject: []map[string]any{
				{
					"id": subjectDID.String(),
					// just for demonstration purposes, what matters is that the credential does not match the presentation definition.
					"IsAdministrator": true,
				},
			},
		}
		presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, otherVerifiableCredential)

		ctx := newTestClient(t)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(context.Background(), clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())
		assert.EqualError(t, err, "invalid_request - presentation submission does not conform to presentation definition (id=)")
		assert.Nil(t, resp)
	})
	t.Run("invalid DPoP header", func(t *testing.T) {
		ctx := newTestClient(t)
		httpRequest := &http.Request{Header: http.Header{"Dpop": []string{"invalid"}}}
		httpRequest.Header.Set("DPoP", "invalid")
		contextWithValue := context.WithValue(context.Background(), httpRequestContextKey{}, httpRequest)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: walletOwnerMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, submissionJSON, presentation.Raw())

		_ = assertOAuthErrorWithCode(t, err, oauth.InvalidDPopProof, "DPoP header is invalid")
		assert.Nil(t, resp)
	})
	t.Run("profile-only scope policy rejects extra scopes", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "example-scope extra-scope").Return(&policy.CredentialProfileMatch{
			CredentialProfileScope: "example-scope",
			WalletOwnerMapping:     walletOwnerMapping,
			ScopePolicy:            policy.ScopePolicyProfileOnly,
			OtherScopes:            []string{"extra-scope"},
		}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, "example-scope extra-scope", submissionJSON, presentation.Raw())

		_ = assertOAuthErrorWithCode(t, err, oauth.InvalidScope, "scope policy 'profile-only' does not allow additional scopes")
		assert.Nil(t, resp)
	})
	t.Run("passthrough scope policy grants all requested scopes", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "example-scope extra-scope").Return(&policy.CredentialProfileMatch{
			CredentialProfileScope: "example-scope",
			WalletOwnerMapping:     walletOwnerMapping,
			ScopePolicy:            policy.ScopePolicyPassthrough,
			OtherScopes:            []string{"extra-scope"},
		}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, "example-scope extra-scope", submissionJSON, presentation.Raw())

		require.NoError(t, err)
		require.IsType(t, HandleTokenRequest200JSONResponse{}, resp)
		tokenResponse := TokenResponse(resp.(HandleTokenRequest200JSONResponse))
		assert.Equal(t, "example-scope extra-scope", *tokenResponse.Scope)
	})
	t.Run("dynamic scope policy - PDP approves all scopes", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "example-scope extra-scope").Return(&policy.CredentialProfileMatch{
			CredentialProfileScope: "example-scope",
			WalletOwnerMapping:     walletOwnerMapping,
			ScopePolicy:            policy.ScopePolicyDynamic,
			OtherScopes:            []string{"extra-scope"},
		}, nil)
		ctx.policy.EXPECT().ScopeEvaluator().Return(ctx.scopeEvaluator)
		// Verify the handler forwards the right ScopeEvaluationInput to the evaluator.
		// AuthZen wire-shape assertions live in TestAuthZenScopeEvaluator (unit) and
		// integration_test.go (end-to-end against an httptest PDP).
		ctx.scopeEvaluator.EXPECT().EvaluateScopes(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, in policy.ScopeEvaluationInput) (map[string]bool, error) {
				assert.Equal(t, "example-scope", in.CredentialProfileScope)
				assert.Equal(t, []string{"example-scope", "extra-scope"}, in.Scopes)
				return map[string]bool{
					"example-scope": true,
					"extra-scope":   true,
				}, nil
			})

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, "example-scope extra-scope", submissionJSON, presentation.Raw())

		require.NoError(t, err)
		require.IsType(t, HandleTokenRequest200JSONResponse{}, resp)
		tokenResponse := TokenResponse(resp.(HandleTokenRequest200JSONResponse))
		assert.Equal(t, "example-scope extra-scope", *tokenResponse.Scope)
	})
	t.Run("dynamic scope policy - PDP partial denial excludes denied scopes", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "example-scope extra-scope other-scope").Return(&policy.CredentialProfileMatch{
			CredentialProfileScope: "example-scope",
			WalletOwnerMapping:     walletOwnerMapping,
			ScopePolicy:            policy.ScopePolicyDynamic,
			OtherScopes:            []string{"extra-scope", "other-scope"},
		}, nil)
		ctx.policy.EXPECT().ScopeEvaluator().Return(ctx.scopeEvaluator)
		ctx.scopeEvaluator.EXPECT().EvaluateScopes(gomock.Any(), gomock.Any()).Return(map[string]bool{
			"example-scope": true,
			"extra-scope":   true,
			"other-scope":   false,
		}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, "example-scope extra-scope other-scope", submissionJSON, presentation.Raw())

		require.NoError(t, err)
		tokenResponse := TokenResponse(resp.(HandleTokenRequest200JSONResponse))
		assert.Equal(t, "example-scope extra-scope", *tokenResponse.Scope)
	})
	t.Run("dynamic scope policy - PDP denies credential profile scope - access_denied", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "example-scope extra-scope").Return(&policy.CredentialProfileMatch{
			CredentialProfileScope: "example-scope",
			WalletOwnerMapping:     walletOwnerMapping,
			ScopePolicy:            policy.ScopePolicyDynamic,
			OtherScopes:            []string{"extra-scope"},
		}, nil)
		ctx.policy.EXPECT().ScopeEvaluator().Return(ctx.scopeEvaluator)
		ctx.scopeEvaluator.EXPECT().EvaluateScopes(gomock.Any(), gomock.Any()).Return(map[string]bool{
			"example-scope": false,
			"extra-scope":   true,
		}, nil)

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, "example-scope extra-scope", submissionJSON, presentation.Raw())

		_ = assertOAuthErrorWithCode(t, err, oauth.AccessDenied, `PDP denied credential profile scope "example-scope"`)
		assert.Nil(t, resp)
	})
	t.Run("dynamic scope policy - PDP error returns server_error", func(t *testing.T) {
		ctx := newTestClient(t)
		ctx.vcVerifier.EXPECT().VerifyVP(gomock.Any(), true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
		ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), "example-scope extra-scope").Return(&policy.CredentialProfileMatch{
			CredentialProfileScope: "example-scope",
			WalletOwnerMapping:     walletOwnerMapping,
			ScopePolicy:            policy.ScopePolicyDynamic,
			OtherScopes:            []string{"extra-scope"},
		}, nil)
		ctx.policy.EXPECT().ScopeEvaluator().Return(ctx.scopeEvaluator)
		ctx.scopeEvaluator.EXPECT().EvaluateScopes(gomock.Any(), gomock.Any()).Return(nil, errors.New("PDP unreachable"))

		resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, "example-scope extra-scope", submissionJSON, presentation.Raw())

		_ = assertOAuthErrorWithCode(t, err, oauth.ServerError, "policy decision point unavailable")
		assert.Nil(t, resp)
	})
	t.Run("fields sharing an id", func(t *testing.T) {
		// Two input descriptors, each selecting one credential by its "kind", both declaring the field id "ura".
		sharedIDDefinition := pe.PresentationDefinition{
			Id: "shared_id",
			InputDescriptors: []*pe.InputDescriptor{
				sharedIDInputDescriptor("organization", "Organization"),
				sharedIDInputDescriptor("delegation", "Delegation"),
			},
		}
		sharedIDMapping := pe.WalletOwnerMapping{pe.WalletOwnerOrganization: sharedIDDefinition}
		sharedIDSubmissionJSON := `{
  "id": "shared_id_submission",
  "definition_id": "shared_id",
  "descriptor_map": [
    {"id": "organization", "path": "$.verifiableCredential[0]", "format": "ldp_vc"},
    {"id": "delegation", "path": "$.verifiableCredential[1]", "format": "ldp_vc"}
  ]
}`
		credentialWith := func(kind string, ura string) vc.VerifiableCredential {
			return vc.VerifiableCredential{
				CredentialSubject: []map[string]any{{"id": subjectDID.String(), "kind": kind, "ura": ura}},
			}
		}
		t.Run("values differ - invalid_request naming the id", func(t *testing.T) {
			presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, credentialWith("Organization", "1"), credentialWith("Delegation", "2"))
			ctx := newTestClient(t)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: sharedIDMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)

			resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, sharedIDSubmissionJSON, presentation.Raw())

			var oauthErr oauth.OAuth2Error
			require.ErrorAs(t, err, &oauthErr)
			assert.Equal(t, oauth.InvalidRequest, oauthErr.Code)
			assert.Equal(t, http.StatusBadRequest, oauthErr.StatusCode())
			assert.Contains(t, oauthErr.Description, "field id 'ura' in input descriptors 'organization' and 'delegation'")
			assert.Nil(t, resp)
		})
		t.Run("values agree - the value becomes the claim in the access token", func(t *testing.T) {
			presentation := test.CreateJSONLDPresentation(t, *subjectDID, proofVisitor, credentialWith("Organization", "1"), credentialWith("Delegation", "1"))
			ctx := newTestClient(t)
			ctx.vcVerifier.EXPECT().VerifyVP(presentation, true, true, gomock.Any()).Return(presentation.VerifiableCredential, nil)
			ctx.policy.EXPECT().FindCredentialProfile(gomock.Any(), requestedScope).Return(&policy.CredentialProfileMatch{CredentialProfileScope: requestedScope, WalletOwnerMapping: sharedIDMapping, ScopePolicy: policy.ScopePolicyProfileOnly}, nil)

			resp, err := ctx.client.handleS2SAccessTokenRequest(contextWithValue, clientID, issuerSubjectID, requestedScope, sharedIDSubmissionJSON, presentation.Raw())

			require.NoError(t, err)
			tokenResponse := TokenResponse(resp.(HandleTokenRequest200JSONResponse))
			var storedToken AccessToken
			require.NoError(t, ctx.client.accessTokenServerStore().Get(tokenResponse.AccessToken, &storedToken))
			assert.Equal(t, "1", storedToken.InputDescriptorConstraintIdMap["ura"])
		})
	})
}

// sharedIDInputDescriptor returns an input descriptor that selects a credential by its credentialSubject.kind and
// declares the field id "ura" on credentialSubject.ura.
func sharedIDInputDescriptor(id string, kind string) *pe.InputDescriptor {
	return &pe.InputDescriptor{
		Id: id,
		Constraints: &pe.Constraints{Fields: []pe.Field{
			{Path: []string{"$.credentialSubject.kind"}, Filter: &pe.Filter{Type: "string", Const: to.Ptr(kind)}},
			{Id: to.Ptr("ura"), Path: []string{"$.credentialSubject.ura"}, Filter: &pe.Filter{Type: "string"}},
		}},
	}
}

func TestWrapper_s2sNonceStore(t *testing.T) {
	t.Run("nonces are kept for the full presentation acceptance window", func(t *testing.T) {
		// A presentation is accepted from (created - clock skew) until (expires + clock skew),
		// so a nonce must be remembered for at least the max. validity plus twice the clock skew.
		acceptanceWindow := s2sMaxPresentationValidity + 2*s2sMaxClockSkew
		ctx := newTestClient(t)
		sessionDatabase := storage.NewMockSessionDatabase(ctx.ctrl)
		mockStorage := storage.NewMockEngine(ctx.ctrl)
		mockStorage.EXPECT().GetSessionDatabase().Return(sessionDatabase)
		ctx.client.storageEngine = mockStorage
		var ttl time.Duration
		sessionDatabase.EXPECT().GetStore(gomock.Any(), "s2s", "nonce").DoAndReturn(func(d time.Duration, _ ...string) storage.SessionStore {
			ttl = d
			return nil
		})

		_ = ctx.client.s2sNonceStore()

		assert.GreaterOrEqual(t, ttl, acceptanceWindow)
	})
}

func TestWrapper_createAccessToken(t *testing.T) {
	credentialSubjectID := did.MustParseDID("did:nuts:B8PUHs2AUHbFF1xLLK4eZjgErEcMXHxs68FteY7NDtCY")
	verificationMethodID := ssi.MustParseURI(credentialSubjectID.String() + "#1")
	credential, err := vc.ParseVerifiableCredential(jsonld.TestOrganizationCredential)
	require.NoError(t, err)
	presentation := test.ParsePresentation(t, vc.VerifiablePresentation{
		VerifiableCredential: []vc.VerifiableCredential{*credential},
		Proof: []interface{}{
			proof.LDProof{
				VerificationMethod: verificationMethodID,
			},
		},
	})
	fieldId := "credential_type"
	definition := pe.PresentationDefinition{
		Id: "definitive",
		InputDescriptors: []*pe.InputDescriptor{
			{
				Id: "1",
				Constraints: &pe.Constraints{
					Fields: []pe.Field{
						{
							Path: []string{"$.type"},
							Id:   &fieldId,
							Filter: &pe.Filter{
								Type: "string",
							},
						},
					},
				},
			},
		},
	}
	submission := pe.PresentationSubmission{
		Id:           "submissive",
		DefinitionId: "definitive",
		DescriptorMap: []pe.InputDescriptorMappingObject{
			{
				Id:     "1",
				Path:   "$.verifiableCredential",
				Format: "ldp_vc",
			},
		},
	}
	dpopToken, _, _ := newSignedTestDPoP()
	verifiablePresentation := test.ParsePresentation(t, presentation)
	pexEnvelopeJSON, _ := json.Marshal(verifiablePresentation)
	pexEnvelope, err := pe.ParseEnvelope(pexEnvelopeJSON)
	pexConsumer := PEXConsumer{
		RequiredPresentationDefinitions: map[pe.WalletOwnerType]pe.PresentationDefinition{
			pe.WalletOwnerOrganization: definition,
		},
		Submissions: map[string]pe.PresentationSubmission{
			"definitive": submission,
		},
		SubmittedEnvelopes: map[string]pe.Envelope{
			"definitive": *pexEnvelope,
		},
	}
	t.Run("ok", func(t *testing.T) {
		ctx := newTestClient(t)

		require.NoError(t, err)
		accessToken, err := ctx.client.createAccessToken(issuerURL.String(), credentialSubjectID.String(), time.Now(), "everything", pexConsumer, dpopToken)

		require.NoError(t, err)
		assert.NotEmpty(t, accessToken.AccessToken)
		assert.Equal(t, "DPoP", accessToken.TokenType)
		assert.Equal(t, 900, *accessToken.ExpiresIn)
		assert.Equal(t, "everything", *accessToken.Scope)

		var storedToken AccessToken
		err = ctx.client.accessTokenServerStore().Get(accessToken.AccessToken, &storedToken)
		require.NoError(t, err)
		assert.Equal(t, accessToken.AccessToken, storedToken.Token)
		assert.Equal(t, submission, storedToken.PresentationSubmissions["definitive"])
		assert.Equal(t, definition, storedToken.PresentationDefinitions[pe.WalletOwnerOrganization])
		assert.Equal(t, []interface{}{"NutsOrganizationCredential", "VerifiableCredential"}, storedToken.InputDescriptorConstraintIdMap["credential_type"])
		expectedVPJSON, _ := presentation.MarshalJSON()
		actualVPJSON, _ := storedToken.VPToken[0].MarshalJSON()
		assert.JSONEq(t, string(expectedVPJSON), string(actualVPJSON))
		assert.Equal(t, issuerURL.String(), storedToken.Issuer)
		assert.NotEmpty(t, storedToken.Expiration)
	})
	t.Run("ok - bearer token", func(t *testing.T) {
		ctx := newTestClient(t)
		accessToken, err := ctx.client.createAccessToken(issuerURL.String(), credentialSubjectID.String(), time.Now(), "everything", pexConsumer, nil)

		require.NoError(t, err)
		assert.NotEmpty(t, accessToken.AccessToken)
		assert.Equal(t, "Bearer", accessToken.TokenType)
	})
}

func TestResolveInputDescriptorValues(t *testing.T) {
	credentialWith := func(ura string) vc.VerifiableCredential {
		return vc.VerifiableCredential{CredentialSubject: []map[string]any{{"ura": ura}}}
	}
	uraField := func(pattern string) pe.Field {
		return pe.Field{Id: to.Ptr("ura"), Path: []string{"$.credentialSubject.ura"}, Filter: &pe.Filter{Type: "string", Pattern: to.Ptr(pattern)}}
	}
	definitionWith := func(fields ...pe.Field) pe.WalletOwnerMapping {
		return pe.WalletOwnerMapping{pe.WalletOwnerOrganization: pe.PresentationDefinition{InputDescriptors: []*pe.InputDescriptor{
			{Id: "first", Constraints: &pe.Constraints{Fields: fields}},
			{Id: "second", Constraints: &pe.Constraints{Fields: fields}},
		}}}
	}
	t.Run("values agree", func(t *testing.T) {
		fields, err := resolveInputDescriptorValues(definitionWith(uraField(".*")), map[string]vc.VerifiableCredential{
			"first": credentialWith("1"), "second": credentialWith("1"),
		})

		require.NoError(t, err)
		assert.Equal(t, map[string]any{"ura": "1"}, fields)
	})
	t.Run("values differ - invalid_request", func(t *testing.T) {
		_, err := resolveInputDescriptorValues(definitionWith(uraField(".*")), map[string]vc.VerifiableCredential{
			"first": credentialWith("1"), "second": credentialWith("2"),
		})

		var oauthErr oauth.OAuth2Error
		require.ErrorAs(t, err, &oauthErr)
		assert.Equal(t, oauth.InvalidRequest, oauthErr.Code)
		assert.Equal(t, "fields sharing an id resolve to different values: field id 'ura' in input descriptors 'first' and 'second'", oauthErr.Description)
		assert.ErrorIs(t, oauthErr.InternalError, pe.ErrConflictingFieldValues)
	})
	t.Run("other failure - server_error", func(t *testing.T) {
		// an invalid regular expression makes resolving the field fail
		_, err := resolveInputDescriptorValues(definitionWith(uraField("[")), map[string]vc.VerifiableCredential{
			"first": credentialWith("1"),
		})

		var oauthErr oauth.OAuth2Error
		require.ErrorAs(t, err, &oauthErr)
		assert.Equal(t, oauth.ServerError, oauthErr.Code)
	})
}
