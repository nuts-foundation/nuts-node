/*
 * Nuts node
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
 */

package patient

import (
	"context"
	"errors"
	"testing"
	"time"

	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/auth/contract"
	"github.com/nuts-foundation/nuts-node/v5/auth/services"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vcr/holder"
	"github.com/nuts-foundation/nuts-node/v5/vcr/issuer"
	"github.com/nuts-foundation/nuts-node/v5/vcr/signature/proof"
	"github.com/nuts-foundation/nuts-node/v5/vcr/verifier"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

var organization = did.MustParseDID("did:nuts:8NYzfsndZJHh6GqzKiSBpyERrFxuX64z6tE5raa7nEjm")

const (
	testContract = "NL:PatientLogin:v1 Ik verklaar gegevens op te halen namens CareBears te Caretown. Deze verklaring is geldig van vrijdag, 14 april 2023 13:30:00 tot zaterdag, 15 april 2023 13:30:00."
	identifier   = "123"
	initials     = "P"
	familyName   = "Tient"
)

// sessionParams returns valid params. Every call returns a new map, so tests can change it.
func sessionParams() map[string]interface{} {
	return map[string]interface{}{
		"referringOrganization": organization.String(),
		"patient": map[string]interface{}{
			"identifier": identifier,
			"initials":   initials,
			"familyName": familyName,
		},
	}
}

func TestSigner_StartSigningSession(t *testing.T) {
	t.Run("add params to session", func(t *testing.T) {
		ss := NewSigner(nil).(*signer)

		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())

		require.NoError(t, err)
		session, ok := ss.store.Take(sp.SessionID())
		require.True(t, ok)
		assert.Equal(t, testContract, session.Contract)
		assert.Equal(t, organization.String(), session.ReferringOrganization)
		assert.Equal(t, identifier, session.Patient.Identifier)
		assert.Equal(t, initials, session.Patient.Initials)
		assert.Equal(t, familyName, session.Patient.FamilyName)
	})

	t.Run("other params are ignored", func(t *testing.T) {
		ss := NewSigner(nil).(*signer)
		params := sessionParams()
		params["contract"] = "other"

		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, params)

		require.NoError(t, err)
		session, _ := ss.store.Take(sp.SessionID())
		assert.Equal(t, testContract, session.Contract)
	})

	t.Run("session is removed when it expires", func(t *testing.T) {
		ss := NewSigner(nil).(*signer)
		ss.signingDuration = time.Millisecond

		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())

		require.NoError(t, err)
		store := ss.store.(*memorySessionStore)
		assert.Eventually(t, func() bool {
			store.lock.Lock()
			defer store.lock.Unlock()
			return len(store.sessions) == 0
		}, 5*time.Second, time.Millisecond)
		_, err = ss.SigningSessionStatus(context.Background(), sp.SessionID())
		assert.ErrorIs(t, err, services.ErrSessionNotFound)
	})

	t.Run("session ID is different for each session", func(t *testing.T) {
		const iterations = 100
		ss := NewSigner(nil).(*signer)
		store := ss.store.(*memorySessionStore)

		for i := 0; i < iterations; i++ {
			sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())
			require.NoError(t, err)
			require.Len(t, sp.SessionID(), 32)
			require.Len(t, store.sessions, i+1)
		}
	})

	t.Run("error - referringOrganization is not a DID", func(t *testing.T) {
		params := sessionParams()
		params["referringOrganization"] = "CareBears"

		_, err := NewSigner(nil).StartSigningSession(contract.Contract{RawContractText: testContract}, params)

		assert.ErrorIs(t, err, did.ErrInvalidDID)
		assert.ErrorContains(t, err, "failed to parse referringOrganization param as DID")
	})

	t.Run("invalid params", func(t *testing.T) {
		setPatient := func(key string, value interface{}) func(map[string]interface{}) {
			return func(params map[string]interface{}) {
				params["patient"].(map[string]interface{})[key] = value
			}
		}
		deletePatient := func(key string) func(map[string]interface{}) {
			return func(params map[string]interface{}) {
				delete(params["patient"].(map[string]interface{}), key)
			}
		}
		tests := []struct {
			name     string
			change   func(params map[string]interface{})
			expected string
		}{
			{"missing referringOrganization", func(p map[string]interface{}) { delete(p, "referringOrganization") }, "missing referring organization"},
			{"non-string referringOrganization", func(p map[string]interface{}) { p["referringOrganization"] = 1 }, "referring organization should be a string"},
			{"null referringOrganization", func(p map[string]interface{}) { p["referringOrganization"] = nil }, "referring organization should be a string"},
			{"missing patient", func(p map[string]interface{}) { delete(p, "patient") }, "missing patient"},
			{"patient is not an object", func(p map[string]interface{}) { p["patient"] = "123" }, "patient should be an object"},
			{"missing identifier", deletePatient("identifier"), "missing/invalid patient identifier"},
			{"empty identifier", setPatient("identifier", ""), "missing/invalid patient identifier"},
			{"non-string identifier", setPatient("identifier", 123), "missing/invalid patient identifier"},
			{"missing initials", deletePatient("initials"), "missing/invalid patient initials"},
			{"empty initials", setPatient("initials", ""), "missing/invalid patient initials"},
			{"non-string initials", setPatient("initials", true), "missing/invalid patient initials"},
			{"missing familyName", deletePatient("familyName"), "missing/invalid patient familyName"},
			{"empty familyName", setPatient("familyName", ""), "missing/invalid patient familyName"},
			{"non-string familyName", setPatient("familyName", []interface{}{"Tient"}), "missing/invalid patient familyName"},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				params := sessionParams()
				test.change(params)
				ss := NewSigner(nil).(*signer)

				_, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, params)

				assert.ErrorAs(t, err, &services.InvalidContractRequestError{})
				assert.ErrorContains(t, err, "invalid session params: "+test.expected)
				assert.Empty(t, ss.store.(*memorySessionStore).sessions)
			})
		}
	})
}

func TestSigner_SigningSessionStatus(t *testing.T) {
	ctx := context.Background()
	testVP := loadVP(t)
	testVC := testVP.VerifiableCredential[0]

	t.Run("first call returns the VP", func(t *testing.T) {
		mockContext := newMockContext(t)
		ss := NewSigner(mockContext.vcr)
		mockContext.issuer.EXPECT().IssueUnstored(ctx, gomock.Any()).Return(&testVC, nil)
		mockContext.holder.EXPECT().BuildVP(ctx, []vc.VerifiableCredential{testVC}, gomock.Any(), &organization, true).Return(&testVP, nil)
		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())
		require.NoError(t, err)

		result, err := ss.SigningSessionStatus(ctx, sp.SessionID())

		require.NoError(t, err)
		assert.Equal(t, SessionCompleted, result.Status())
		vp, err := result.VerifiablePresentation()
		require.NoError(t, err)
		assert.Equal(t, &testVP, vp)

		// the VP can only be retrieved once
		_, err = ss.SigningSessionStatus(ctx, sp.SessionID())
		assert.ErrorIs(t, err, services.ErrSessionNotFound)
	})

	t.Run("correct options are passed to issuer and holder", func(t *testing.T) {
		mockContext := newMockContext(t)
		ss := NewSigner(mockContext.vcr)
		mockContext.issuer.EXPECT().IssueUnstored(ctx, gomock.Any()).DoAndReturn(
			func(_ context.Context, unsignedCredential vc.VerifiableCredential) (*vc.VerifiableCredential, error) {
				assert.Equal(t, organization.URI(), unsignedCredential.Issuer)
				assert.Equal(t, []ssi.URI{ssi.MustParseURI("NutsPatientCredential")}, unsignedCredential.Type)
				require.NotNil(t, unsignedCredential.ExpirationDate)
				assert.Equal(t, 24*time.Hour, unsignedCredential.ExpirationDate.Sub(unsignedCredential.IssuanceDate))
				assert.Equal(t, []interface{}{
					map[string]interface{}{
						"id":   organization.String(),
						"type": "Organization",
						"member": map[string]interface{}{
							"identifier": identifier,
							"member": map[string]interface{}{
								"initials":   initials,
								"familyName": familyName,
								"type":       "Patient",
							},
						},
					},
				}, unsignedCredential.CredentialSubject)
				return &testVC, nil
			})
		mockContext.holder.EXPECT().BuildVP(ctx, gomock.Len(1), gomock.Any(), &organization, true).DoAndReturn(
			func(_ context.Context, _ []vc.VerifiableCredential, options holder.PresentationOptions, _ *did.DID, _ bool) (*vc.VerifiablePresentation, error) {
				assert.Equal(t, []ssi.URI{ssi.MustParseURI("NutsPatientPresentation")}, options.AdditionalTypes)
				assert.Equal(t, testContract, *options.ProofOptions.Challenge)
				assert.Equal(t, proof.AuthenticationProofPurpose, options.ProofOptions.ProofPurpose)
				return &testVP, nil
			})
		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())
		require.NoError(t, err)

		_, err = ss.SigningSessionStatus(ctx, sp.SessionID())

		require.NoError(t, err)
	})

	t.Run("error for unknown session", func(t *testing.T) {
		_, err := NewSigner(nil).SigningSessionStatus(ctx, "unknown")

		assert.Equal(t, services.ErrSessionNotFound, err)
	})

	t.Run("error on VC issuance", func(t *testing.T) {
		mockContext := newMockContext(t)
		ss := NewSigner(mockContext.vcr)
		mockContext.issuer.EXPECT().IssueUnstored(ctx, gomock.Any()).Return(nil, errors.New("error"))
		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())
		require.NoError(t, err)

		_, err = ss.SigningSessionStatus(ctx, sp.SessionID())

		assert.EqualError(t, err, "failed to create VerifiablePresentation: issue VC failed: error")
	})

	t.Run("error on building VP", func(t *testing.T) {
		mockContext := newMockContext(t)
		ss := NewSigner(mockContext.vcr)
		mockContext.issuer.EXPECT().IssueUnstored(ctx, gomock.Any()).Return(&testVC, nil)
		mockContext.holder.EXPECT().BuildVP(ctx, gomock.Len(1), gomock.Any(), &organization, true).Return(nil, errors.New("error"))
		sp, err := ss.StartSigningSession(contract.Contract{RawContractText: testContract}, sessionParams())
		require.NoError(t, err)

		_, err = ss.SigningSessionStatus(ctx, sp.SessionID())

		assert.EqualError(t, err, "failed to create VerifiablePresentation: error")
	})
}

type mockContext struct {
	vcr      *vcr.MockVCR
	holder   *holder.MockHolder
	issuer   *issuer.MockIssuer
	verifier *verifier.MockVerifier
}

func newMockContext(t *testing.T) mockContext {
	ctrl := gomock.NewController(t)

	mockVCR := vcr.NewMockVCR(ctrl)
	mockHolder := holder.NewMockHolder(ctrl)
	mockIssuer := issuer.NewMockIssuer(ctrl)
	mockVerifier := verifier.NewMockVerifier(ctrl)

	mockVCR.EXPECT().Holder().Return(mockHolder).AnyTimes()
	mockVCR.EXPECT().Issuer().Return(mockIssuer).AnyTimes()
	mockVCR.EXPECT().Verifier().Return(mockVerifier).AnyTimes()

	return mockContext{
		vcr:      mockVCR,
		issuer:   mockIssuer,
		holder:   mockHolder,
		verifier: mockVerifier,
	}
}
