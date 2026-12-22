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
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/audit"
	"github.com/nuts-foundation/nuts-node/v5/auth/contract"
	"github.com/nuts-foundation/nuts-node/v5/auth/services"
	"github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/crypto/util"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v5/vcr/issuer"
	"github.com/nuts-foundation/nuts-node/v5/vcr/verifier"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// vpIssuanceTime is the moment at which test/vp.json was created. The fixed offset keeps the tests independent of
// the time zone of the machine.
var vpIssuanceTime = time.Date(2023, 4, 14, 13, 40, 0, 0, time.FixedZone("CEST", 2*60*60))
var vpValidTime = vpIssuanceTime.Add(time.Minute)

func TestSigner_Validator_Roundtrip(t *testing.T) {
	vcrContext := newVCRContext(t)
	ss := NewSigner(vcrContext.VCR).(*signer)
	session := Session{
		Contract:              testContract,
		ReferringOrganization: organization.String(),
		Patient:               Patient{Identifier: identifier, Initials: initials, FamilyName: familyName},
	}
	createdVP, err := ss.createVP(audit.TestContext(), session, vpIssuanceTime)
	require.NoError(t, err)
	// NutsPatientCredential does not need to be trusted, but the issuer needs to have a trusted NutsOrganizationCredential.
	// Issue() automatically trusts the issuer, so untrust it for asserting trust chain behavior
	err = vcrContext.VCR.Untrust(ssi.MustParseURI(credentialType), organization.URI())
	require.NoError(t, err)

	t.Run("VP is valid", func(t *testing.T) {
		result, err := NewValidator(vcrContext.VCR).VerifyVP(*createdVP, &vpValidTime)

		require.NoError(t, err)
		assert.Empty(t, result.Reason())
		assert.Equal(t, contract.Valid, result.Validity())
		assert.Equal(t, identifier, result.DisclosedAttribute(services.UsernameClaim))
	})

	t.Run("credential is not stored by the issuer", func(t *testing.T) {
		credentials, err := vcrContext.VCR.Issuer().SearchCredential(ssi.MustParseURI(credentialType), organization, nil)

		require.NoError(t, err)
		assert.Empty(t, credentials)
	})
}

// TestValidator_VerifyVP_existingPresentation verifies a stored presentation, so that a change of the format is noticed.
func TestValidator_VerifyVP_existingPresentation(t *testing.T) {
	vcrContext := newVCRContext(t)
	validator := NewValidator(vcrContext.VCR)

	t.Run("ok", func(t *testing.T) {
		result, err := validator.VerifyVP(loadVP(t), &vpValidTime)

		require.NoError(t, err)
		assert.Empty(t, result.Reason())
		assert.Equal(t, contract.Valid, result.Validity())
		assert.Equal(t, map[string]string{
			services.UsernameClaim:        "123",
			services.InitialsTokenClaim:   "P",
			services.FamilyNameTokenClaim: "Tient",
			services.UserRoleClaim:        "patient",
			services.AssuranceLevelClaim:  "low",
		}, result.DisclosedAttributes())
		assert.Equal(t, "CareBears", result.ContractAttribute(contract.LegalEntityAttr))
		assert.Equal(t, "Caretown", result.ContractAttribute(contract.LegalEntityCityAttr))
	})

	t.Run("error - patient changed after signing", func(t *testing.T) {
		tests := map[string]string{
			"identifier": `"identifier":"123"`,
			"initials":   `"initials":"P"`,
			"familyName": `"familyName":"Tient"`,
		}
		for name, original := range tests {
			t.Run(name, func(t *testing.T) {
				data, err := os.ReadFile("./test/vp.json")
				require.NoError(t, err)
				require.Equal(t, 1, strings.Count(string(data), original))
				changed := strings.Replace(string(data), original, `"`+name+`":"changed"`, 1)
				vp := vc.VerifiablePresentation{}
				require.NoError(t, json.Unmarshal([]byte(changed), &vp))

				result, err := validator.VerifyVP(vp, &vpValidTime)

				require.NoError(t, err)
				assert.Equal(t, contract.Invalid, result.Validity())
				assert.Contains(t, result.Reason(), "invalid signature")
				assert.Empty(t, result.DisclosedAttributes())
			})
		}
	})
}

func TestValidator_VerifyVP(t *testing.T) {
	vp := loadVP(t)
	testCredential := vp.VerifiableCredential[0]
	// withProof returns the VP with a changed proof
	withProof := func(t *testing.T, key string, value interface{}) vc.VerifiablePresentation {
		result := loadVP(t)
		result.Proof[0].(map[string]interface{})[key] = value
		return result
	}

	t.Run("ok using mocks", func(t *testing.T) {
		mockContext := newMockContext(t)
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, &vpValidTime).Return([]vc.VerifiableCredential{testCredential}, nil)
		mockContext.vcr.EXPECT().Search(gomock.Any(), gomock.Any(), false, &vpValidTime).Return([]vc.VerifiableCredential{testCredential}, nil)

		result, err := NewValidator(mockContext.vcr).VerifyVP(vp, &vpValidTime)

		require.NoError(t, err)
		assert.Empty(t, result.Reason())
		assert.Equal(t, contract.Valid, result.Validity())
		assert.Equal(t, "NutsPatientPresentation", result.VPType())
		assert.Equal(t, "123", result.DisclosedAttribute(services.UsernameClaim))
		assert.Equal(t, "low", result.DisclosedAttribute(services.AssuranceLevelClaim))
		assert.Equal(t, "", result.DisclosedAttribute(services.PrefixTokenClaim))
		assert.Equal(t, "P", result.DisclosedAttribute(services.InitialsTokenClaim))
		assert.Equal(t, "Tient", result.DisclosedAttribute(services.FamilyNameTokenClaim))
		assert.Equal(t, "", result.DisclosedAttribute(services.EmailTokenClaim))
		assert.Equal(t, "patient", result.DisclosedAttribute(services.UserRoleClaim))
	})

	t.Run("technical error on verify", func(t *testing.T) {
		mockContext := newMockContext(t)
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, nil).Return(nil, errors.New("error"))

		_, err := NewValidator(mockContext.vcr).VerifyVP(vp, nil)

		assert.EqualError(t, err, "error")
	})

	t.Run("verification error on verify", func(t *testing.T) {
		mockContext := newMockContext(t)
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, nil).Return(nil, verifier.VerificationError{})

		result, err := NewValidator(mockContext.vcr).VerifyVP(vp, nil)

		require.NoError(t, err)
		assert.Equal(t, contract.Invalid, result.Validity())
		assert.Equal(t, "verification error: ", result.Reason())
	})

	t.Run("technical error on search", func(t *testing.T) {
		mockContext := newMockContext(t)
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, nil).Return([]vc.VerifiableCredential{testCredential}, nil)
		mockContext.vcr.EXPECT().Search(gomock.Any(), gomock.Any(), false, nil).Return(nil, errors.New("error"))

		_, err := NewValidator(mockContext.vcr).VerifyVP(vp, nil)

		assert.EqualError(t, err, "unable to check NutsPatientCredential trust status using NutsOrganizationCredential: error")
	})

	t.Run("error - issuer does not have trusted NutsOrganizationCredential", func(t *testing.T) {
		mockContext := newMockContext(t)
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, &vpValidTime).Return([]vc.VerifiableCredential{testCredential}, nil)
		mockContext.vcr.EXPECT().Search(gomock.Any(), gomock.Any(), false, &vpValidTime).Return([]vc.VerifiableCredential{}, nil)

		result, err := NewValidator(mockContext.vcr).VerifyVP(vp, &vpValidTime)

		require.NoError(t, err)
		assert.Equal(t, contract.Invalid, result.Validity())
		assert.Equal(t, "NutsPatientCredential rejected, issuer does not have a trusted NutsOrganizationCredential", result.Reason())
	})

	// The credentials and the proof are correct, but the contract isn't.
	contractTests := []struct {
		name     string
		contract interface{}
		at       time.Time
		expected string
	}{
		{"missing contract", nil, vpValidTime, "challenge is required"},
		{"broken contract", "invalid", vpValidTime, "invalid contract text: could not extract contract version, language and type"},
		{"contract is expired", testContract, vpValidTime.Add(48 * time.Hour), "invalid contract text: invalid period: contract is expired"},
		{"contract is not yet valid", testContract, vpValidTime.Add(-48 * time.Hour), "invalid contract text: invalid period: contract is not yet valid"},
		{
			"Dutch contract of another type",
			"NL:BehandelaarLogin:v3 Hierbij verklaar ik te handelen in naam van CareBears te Caretown. Deze verklaring is geldig van vrijdag, 14 april 2023 13:30:00 tot zaterdag, 15 april 2023 13:30:00.",
			vpValidTime,
			"could not find contract template for language 'NL', type 'BehandelaarLogin' and version 'v3'",
		},
		{
			"English contract of another type",
			"EN:PractitionerLogin:v3 I hereby declare to act on behalf of CareBears located in Caretown. This declaration is valid from Friday, 14 April 2023 13:30:00 until Saturday, 15 April 2023 13:30:00.",
			vpValidTime,
			"could not find contract template for language 'EN', type 'PractitionerLogin' and version 'v3'",
		},
	}
	for _, test := range contractTests {
		t.Run("error - "+test.name, func(t *testing.T) {
			mockContext := newMockContext(t)
			vp := withProof(t, "challenge", test.contract)
			mockContext.verifier.EXPECT().VerifyVP(vp, true, true, &test.at).Return([]vc.VerifiableCredential{testCredential}, nil)
			mockContext.vcr.EXPECT().Search(gomock.Any(), gomock.Any(), false, &test.at).Return([]vc.VerifiableCredential{testCredential}, nil)

			result, err := NewValidator(mockContext.vcr).VerifyVP(vp, &test.at)

			require.NoError(t, err)
			assert.Equal(t, contract.Invalid, result.Validity())
			assert.Equal(t, test.expected, result.Reason())
		})
	}

	t.Run("error - contract is expired at the current time", func(t *testing.T) {
		mockContext := newMockContext(t)
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, nil).Return([]vc.VerifiableCredential{testCredential}, nil)
		mockContext.vcr.EXPECT().Search(gomock.Any(), gomock.Any(), false, nil).Return([]vc.VerifiableCredential{testCredential}, nil)

		result, err := NewValidator(mockContext.vcr).VerifyVP(vp, nil)

		require.NoError(t, err)
		assert.Equal(t, contract.Invalid, result.Validity())
		assert.Equal(t, "invalid contract text: invalid period: contract is expired", result.Reason())
	})

	// The VP is refused before the organization credential is searched.
	otherIssuer := testCredential
	otherIssuer.Issuer = ssi.MustParseURI("did:nuts:a")
	otherSubject := testCredential
	otherSubject.CredentialSubject = []interface{}{map[string]interface{}{"id": "did:nuts:a"}}
	twoSubjects := testCredential
	twoSubjects.CredentialSubject = append(append([]interface{}{}, testCredential.CredentialSubject...), testCredential.CredentialSubject...)
	missingProof := loadVP(t)
	missingProof.Proof = nil
	credentialTests := []struct {
		name        string
		vp          vc.VerifiablePresentation
		credentials []vc.VerifiableCredential
		expected    string
	}{
		{"missing credential", vp, nil, "exactly 1 PatientIdentityCredential is required"},
		{"two credentials", vp, []vc.VerifiableCredential{testCredential, testCredential}, "exactly 1 PatientIdentityCredential is required"},
		{"missing proof", missingProof, []vc.VerifiableCredential{testCredential}, "exactly 1 Proof is required"},
		{"incorrect proof type", withProof(t, "type", "other"), []vc.VerifiableCredential{testCredential}, "proof must be of type JsonWebSignature2020"},
		{"signer is not the issuer", vp, []vc.VerifiableCredential{otherIssuer}, "signer must be credential issuer"},
		{"two credential subjects", vp, []vc.VerifiableCredential{twoSubjects}, "exactly 1 credentialSubject is required"},
		{"signer is not the subject", vp, []vc.VerifiableCredential{otherSubject}, "signer must be credentialSubject"},
	}
	for _, test := range credentialTests {
		t.Run("error - "+test.name, func(t *testing.T) {
			mockContext := newMockContext(t)
			mockContext.verifier.EXPECT().VerifyVP(test.vp, true, true, nil).Return(test.credentials, nil)

			result, err := NewValidator(mockContext.vcr).VerifyVP(test.vp, nil)

			require.NoError(t, err)
			assert.Equal(t, contract.Invalid, result.Validity())
			assert.Equal(t, test.expected, result.Reason())
		})
	}

	t.Run("error - missing attribute", func(t *testing.T) {
		mockContext := newMockContext(t)
		withoutPatient := testCredential
		withoutPatient.CredentialSubject = []interface{}{map[string]interface{}{"id": organization.String(), "type": "Organization"}}
		mockContext.verifier.EXPECT().VerifyVP(vp, true, true, &vpValidTime).Return([]vc.VerifiableCredential{withoutPatient}, nil)
		mockContext.vcr.EXPECT().Search(gomock.Any(), gomock.Any(), false, &vpValidTime).Return([]vc.VerifiableCredential{testCredential}, nil)

		result, err := NewValidator(mockContext.vcr).VerifyVP(vp, &vpValidTime)

		require.NoError(t, err)
		assert.Equal(t, contract.Invalid, result.Validity())
		assert.Equal(t, "credentialSubject.member.identifier is required", result.Reason())
	})
}

func Test_validateRequiredAttributes(t *testing.T) {
	valid := PatientIdentityCredentialSubject{
		Type: "Organization",
		Member: PatientIdentityCredentialMember{
			Identifier: identifier,
			Member: PatientIdentityCredentialMemberMember{
				Initials:   initials,
				FamilyName: familyName,
				Type:       "Patient",
			},
		},
	}

	t.Run("ok", func(t *testing.T) {
		assert.NoError(t, validateRequiredAttributes(valid))
	})

	tests := []struct {
		expected string
		change   func(*PatientIdentityCredentialSubject)
	}{
		{
			"credentialSubject.type must be \"Organization\"",
			func(subject *PatientIdentityCredentialSubject) { subject.Type = "Not Organization" },
		},
		{
			"credentialSubject.member.identifier is required",
			func(subject *PatientIdentityCredentialSubject) { subject.Member.Identifier = "" },
		},
		{
			"credentialSubject.member.member.initials is required",
			func(subject *PatientIdentityCredentialSubject) { subject.Member.Member.Initials = "" },
		},
		{
			"credentialSubject.member.member.familyName is required",
			func(subject *PatientIdentityCredentialSubject) { subject.Member.Member.FamilyName = "" },
		},
		{
			"credentialSubject.member.member.type must be \"Patient\"",
			func(subject *PatientIdentityCredentialSubject) { subject.Member.Member.Type = "Not Patient" },
		},
	}
	for _, test := range tests {
		t.Run(test.expected, func(t *testing.T) {
			subject := valid
			test.change(&subject)

			assert.EqualError(t, validateRequiredAttributes(subject), test.expected)
		})
	}
}

func Test_patientVerificationResult(t *testing.T) {
	t.Run("ok - getters return expected values", func(t *testing.T) {
		vr := contract.VPVerificationResult(patientVerificationResult{
			Status:              "success",
			InvalidReason:       "timeout",
			contractAttributes:  map[string]string{"cAttr1": "test1"},
			disclosedAttributes: map[string]string{"dAttr1": "test2"},
		})

		assert.Equal(t, contract.State("success"), vr.Validity())
		assert.Equal(t, "timeout", vr.Reason())
		assert.Equal(t, map[string]string{"cAttr1": "test1"}, vr.ContractAttributes())
		assert.Equal(t, map[string]string{"dAttr1": "test2"}, vr.DisclosedAttributes())
		assert.Equal(t, "NutsPatientPresentation", vr.VPType())
		assert.Equal(t, "test1", vr.ContractAttribute("cAttr1"))
		assert.Equal(t, "test2", vr.DisclosedAttribute("dAttr1"))
	})
}

func loadVP(t *testing.T) vc.VerifiablePresentation {
	data, err := os.ReadFile("./test/vp.json")
	require.NoError(t, err)
	vp := vc.VerifiablePresentation{}
	require.NoError(t, json.Unmarshal(data, &vp))
	return vp
}

// newVCRContext returns a VCR with in-memory databases, in which the organization that signed test/vp.json has a
// DID document, a private key and a trusted NutsOrganizationCredential. Credentials are issued at vpIssuanceTime.
func newVCRContext(t *testing.T) vcr.TestVCRContext {
	originalTimeFunc := issuer.TimeFunc
	issuer.TimeFunc = func() time.Time { return vpIssuanceTime }
	t.Cleanup(func() { issuer.TimeFunc = originalTimeFunc })

	keyStore := crypto.NewMemoryStorage()
	vcrContext := vcr.NewTestVCRContext(t, crypto.NewTestCryptoInstance(keyStore))

	didDocument := did.Document{}
	data, err := os.ReadFile("../selfsigned/test/diddocument.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &didDocument))
	tx := didstore.TestTransaction(didDocument)
	tx.SigningTime = vpIssuanceTime.Add(-time.Hour)
	require.NoError(t, vcrContext.DIDStore.Add(didDocument, tx))

	data, err = os.ReadFile("../selfsigned/test/private.pem")
	require.NoError(t, err)
	privateKey, err := util.PemToPrivateKey(data)
	require.NoError(t, err)
	require.NoError(t, keyStore.SavePrivateKey(context.Background(), didDocument.VerificationMethod[0].ID.String(), privateKey))

	organizationCredential, err := vcrContext.VCR.Issuer().Issue(audit.TestContext(), vc.VerifiableCredential{
		Context: []ssi.URI{credential.NutsV1ContextURI},
		Type:    []ssi.URI{ssi.MustParseURI("NutsOrganizationCredential")},
		Issuer:  organization.URI(),
		CredentialSubject: []interface{}{
			credential.NutsOrganizationCredentialSubject{
				ID:           organization.String(),
				Organization: map[string]string{"name": "CareBears", "city": "Caretown"},
			},
		},
	}, false, false)
	require.NoError(t, err)
	require.NoError(t, vcrContext.VCR.StoreCredential(*organizationCredential, nil)) // Need to explicitly store, since we didn't publish it.
	return vcrContext
}
