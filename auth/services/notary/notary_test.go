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

package notary

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/audit"
	"github.com/nuts-foundation/nuts-node/v5/auth/contract"
	"github.com/nuts-foundation/nuts-node/v5/auth/services"
	irmaService "github.com/nuts-foundation/nuts-node/v5/auth/services/irma"
	"github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/crypto/util"
	"github.com/nuts-foundation/nuts-node/v5/jsonld"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v5/vcr/verifier"
	"github.com/nuts-foundation/nuts-node/v5/vdr"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didservice"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/nuts-foundation/nuts-node/v5/vdr/types"
	irma "github.com/privacybydesign/irmago"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

var orgID = vdr.TestDIDA

func TestContract_DrawUpContract(t *testing.T) {
	ctx := context.Background()
	template := contract.Template{
		Template: "Organisation Name: {{legal_entity}} in {{legal_entity_city}}, valid from {{valid_from}} to {{valid_to}}",
	}
	validFrom := time.Unix(0, 0)
	duration := 10 * time.Minute

	// Create DID document for org
	keyID := orgID
	keyID.Fragment = "key-1"

	searchTerms := []vcr.SearchTerm{
		{IRIPath: jsonld.CredentialSubjectPath, Value: orgID.String()},
		{IRIPath: jsonld.OrganizationNamePath, Type: vcr.NotNil},
		{IRIPath: jsonld.OrganizationCityPath, Type: vcr.NotNil},
	}

	testCredential := vc.VerifiableCredential{}
	_ = json.Unmarshal([]byte(jsonld.TestOrganizationCredential), &testCredential)

	t.Run("draw up valid contract", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return([]vc.VerifiableCredential{testCredential}, nil)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)
		require.NoError(t, err)

		assert.NotNil(t, drawnUpContract)
		assert.Equal(t, "Organisation Name: CareBears in Caretown, valid from Thursday, 1 January 1970 01:00:00 to Thursday, 1 January 1970 01:10:00", drawnUpContract.RawContractText)
	})

	t.Run("draw up valid contract using preferred VC", func(t *testing.T) {
		test := buildContext(t)
		defer test.ctrl.Finish()

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, &testCredential)
		require.NoError(t, err)

		assert.NotNil(t, drawnUpContract)
		assert.Equal(t, "Organisation Name: CareBears in Caretown, valid from Thursday, 1 January 1970 01:00:00 to Thursday, 1 January 1970 01:10:00", drawnUpContract.RawContractText)
	})

	t.Run("no given duration uses default", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return([]vc.VerifiableCredential{testCredential}, nil)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, 0, nil)
		require.NoError(t, err)

		assert.NotNil(t, drawnUpContract)
		assert.Equal(t, "Organisation Name: CareBears in Caretown, valid from Thursday, 1 January 1970 01:00:00 to Thursday, 1 January 1970 01:15:00", drawnUpContract.RawContractText)
	})

	t.Run("no given time uses time.Now()", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return([]vc.VerifiableCredential{testCredential}, nil)

		timeNow = func() time.Time {
			return time.Unix(0, 0).Add(10 * time.Second)
		}
		defer func() { timeNow = time.Now }()
		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, time.Time{}, 0, nil)
		require.NoError(t, err)

		assert.NotNil(t, drawnUpContract)
		assert.Equal(t, "Organisation Name: CareBears in Caretown, valid from Thursday, 1 January 1970 01:00:10 to Thursday, 1 January 1970 01:15:10", drawnUpContract.RawContractText)
	})

	t.Run("nok - unknown organization", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return("", types.ErrNotFound)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		assert.EqualError(t, err, "could not draw up contract: no valid organization credential at provided validFrom date")
		assert.Nil(t, drawnUpContract)
	})

	t.Run("nok - unknown private key", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(false)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		assert.EqualError(t, err, "could not draw up contract: organization is not managed by this node: missing organization private key")
		assert.Nil(t, drawnUpContract)
	})

	t.Run("nok - other DID resolver error", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return("", errors.New("error occurred"))

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		assert.EqualError(t, err, "could not draw up contract: error occurred")
		assert.Nil(t, drawnUpContract)
	})

	t.Run("nok - could not find credential", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return(nil, errors.New("error occurred"))

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		assert.EqualError(t, err, "could not find a credential: error occurred")
		assert.Nil(t, drawnUpContract)
	})

	t.Run("nok - render error", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return([]vc.VerifiableCredential{testCredential}, nil)

		template := contract.Template{
			Template: "Organisation Name: {{{legal_entity}}, valid from {{valid_from}} to {{valid_to}}",
		}

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		assert.EqualError(t, err, "could not draw up contract: could not render contract template: line 1: unmatched open tag")
		assert.Nil(t, drawnUpContract)
	})

	t.Run("ok - multiple (matching) VCs", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return([]vc.VerifiableCredential{testCredential, testCredential}, nil)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		require.NoError(t, err)
		assert.NotNil(t, drawnUpContract)
		assert.Equal(t, "Organisation Name: CareBears in Caretown, valid from Thursday, 1 January 1970 01:00:00 to Thursday, 1 January 1970 01:10:00", drawnUpContract.RawContractText)
	})

	t.Run("nok - multiple non-matching VCs", func(t *testing.T) {
		test := buildContext(t)

		testCredential2 := vc.VerifiableCredential{}
		_ = json.Unmarshal([]byte(jsonld.TestCredential), &testCredential2)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)
		test.vcr.EXPECT().Search(context.Background(), searchTerms, false, nil).Return([]vc.VerifiableCredential{testCredential, testCredential2}, nil)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, nil)

		assert.EqualError(t, err, "could not draw up contract: found multiple non-matching VCs, which is not supported")
		assert.Nil(t, drawnUpContract)
	})

	t.Run("nok - given VC does not contain organization name", func(t *testing.T) {
		test := buildContext(t)

		test.keyResolver.EXPECT().ResolveSigningKeyID(orgID, gomock.Any()).Return(keyID.String(), nil)
		test.keyStore.EXPECT().Exists(ctx, keyID.String()).Return(true)

		drawnUpContract, err := test.notary.DrawUpContract(ctx, template, orgID, validFrom, duration, &vc.VerifiableCredential{})

		assert.EqualError(t, err, "verifiable credential does not contain an organization name and city")
		assert.Nil(t, drawnUpContract)
	})
}

func TestNewContractNotary(t *testing.T) {
	t.Run("adds all services", func(t *testing.T) {
		instance := NewNotary(
			Config{
				ContractValidity: 60 * time.Minute,
			},
			vcr.NewTestVCRInstance(t),
			didservice.KeyResolver{Store: didstore.NewTestStore(t)},
			crypto.NewMemoryCryptoInstance(),
			nil,
			nil,
		)

		require.NotNil(t, instance)

		n, ok := instance.(*notary)
		require.True(t, ok)

		assert.NotNil(t, n.vcr)
		assert.NotNil(t, n.keyResolver)
		assert.NotNil(t, n.privateKeyStore)
		assert.NotNil(t, n.config.ContractValidity)
	})
}

const qrURL = "https://api.nuts-test.example" + irmaService.IrmaMountPath + "/123-session-ref-123"

func TestService_CreateContractSession(t *testing.T) {

	t.Run("Create a new session", func(t *testing.T) {
		ctx := buildContext(t)

		request := services.CreateSessionRequest{
			Message:      "en:test:v1 message to sign",
			SigningMeans: irmaService.ContractFormat,
		}
		store := contract.TemplateStore{"en": {"test": {"v1": &contract.Template{Template: request.Message}}}}
		ctx.notary.contractTemplateStore = store

		ctx.signerMock.EXPECT().StartSigningSession(gomock.Any(), gomock.Any()).Return(irmaService.SessionPtr{ID: "abc-sessionid-abc", QrCodeInfo: irma.Qr{URL: qrURL, Type: irma.ActionSigning}}, nil)

		result, err := ctx.notary.CreateSigningSession(request)

		require.NoError(t, err)

		irmaResult := result.(irmaService.SessionPtr)

		assert.Equal(t, irmaResult.QrCodeInfo.URL, qrURL, "qrCode should contain the correct URL")
		assert.Equal(t, irmaResult.QrCodeInfo.Type, irma.ActionSigning, "qrCode type should be signing")
	})
}

func TestContract_Configure(t *testing.T) {
	t.Run("ok - config valid", func(t *testing.T) {
		c := notary{
			config: Config{
				PublicURL:             "url",
				IrmaConfigPath:        "../../../development/irma",
				IrmaSchemeManager:     "empty",
				AutoUpdateIrmaSchemas: false,
				ContractValidators:    []string{"irma", "dummy"},
			},
		}

		assert.NoError(t, c.Configure())
	})
}

func TestContract_PatientMeans(t *testing.T) {
	const language, version = contract.Language("NL"), contract.Version("v1")
	const patientContract = "NL:PatientLogin:v1 Ik verklaar gegevens op te halen namens CareBears te Caretown. Deze verklaring is geldig van vrijdag, 14 april 2023 13:30:00 tot zaterdag, 15 april 2023 13:30:00."
	const practitionerContract = "NL:BehandelaarLogin:v3 Hierbij verklaar ik te handelen in naam van CareBears te Caretown. Deze verklaring is geldig van vrijdag, 14 april 2023 13:30:00 tot zaterdag, 15 april 2023 13:30:00."
	organization := did.MustParseDID("did:nuts:8NYzfsndZJHh6GqzKiSBpyERrFxuX64z6tE5raa7nEjm")
	patientParams := map[string]interface{}{
		"referringOrganization": organization.String(),
		"patient": map[string]interface{}{
			"identifier": "123",
			"initials":   "P",
			"familyName": "Tient",
		},
	}
	employeeParams := map[string]interface{}{
		"employer": organization.String(),
		"employee": map[string]interface{}{
			"identifier": "user@example.com",
			"initials":   "T",
			"familyName": "Tester",
		},
	}
	newNotary := func(t *testing.T, vcrInstance vcr.VCR, contractValidators ...string) services.ContractNotary {
		instance := NewNotary(Config{PublicURL: "http://localhost", ContractValidators: contractValidators}, vcrInstance, nil, nil, nil, nil)
		require.NoError(t, instance.Configure())
		return instance
	}

	t.Run("disabled", func(t *testing.T) {
		instance := newNotary(t, nil, "employeeid", "dummy")

		assert.Nil(t, instance.ContractTemplate("PatientLogin", language, version))
		_, err := instance.CreateSigningSession(services.CreateSessionRequest{SigningMeans: "patientid", Message: patientContract, Params: patientParams})
		assert.ErrorIs(t, err, ErrUnknownSigningMeans)
		_, err = instance.VerifyVP(vc.VerifiablePresentation{Type: []ssi.URI{ssi.MustParseURI("NutsPatientPresentation")}}, nil)
		assert.EqualError(t, err, "unknown VerifiablePresentation type: NutsPatientPresentation")
	})

	t.Run("enabled", func(t *testing.T) {
		instance := newNotary(t, nil, "employeeid", "patientid")

		assert.NotNil(t, instance.ContractTemplate("PatientLogin", language, version))
		assert.NotNil(t, instance.ContractTemplate("BehandelaarLogin", language, "v3"))
		assert.Nil(t, instance.ContractTemplate("Unknown", language, version))
		_, err := instance.CreateSigningSession(services.CreateSessionRequest{SigningMeans: "patientid", Message: patientContract, Params: patientParams})
		assert.NoError(t, err)
	})

	t.Run("enabled - patient means can't sign other contracts", func(t *testing.T) {
		instance := newNotary(t, nil, "employeeid", "patientid")

		_, err := instance.CreateSigningSession(services.CreateSessionRequest{SigningMeans: "patientid", Message: practitionerContract, Params: patientParams})

		assert.EqualError(t, err, "could not find contract template for language 'NL', type 'BehandelaarLogin' and version 'v3'")
	})

	t.Run("enabled - other means can't sign a patient contract", func(t *testing.T) {
		instance := newNotary(t, nil, "employeeid", "dummy", "patientid")

		for _, means := range []string{"employeeid", "dummy"} {
			_, err := instance.CreateSigningSession(services.CreateSessionRequest{SigningMeans: means, Message: practitionerContract, Params: employeeParams})
			assert.NoError(t, err)
			_, err = instance.CreateSigningSession(services.CreateSessionRequest{SigningMeans: means, Message: patientContract, Params: employeeParams})
			assert.EqualError(t, err, "could not find contract template for language 'NL', type 'PatientLogin' and version 'v1'")
		}
	})

	t.Run("enabled - employee presentation with a patient contract is invalid", func(t *testing.T) {
		data, err := os.ReadFile("../selfsigned/test/vp.json")
		require.NoError(t, err)
		vp := vc.VerifiablePresentation{}
		require.NoError(t, json.Unmarshal(data, &vp))
		vp.Proof[0].(map[string]interface{})["challenge"] = patientContract
		ctrl := gomock.NewController(t)
		mockVCR := vcr.NewMockVCR(ctrl)
		mockVerifier := verifier.NewMockVerifier(ctrl)
		mockVCR.EXPECT().Verifier().Return(mockVerifier)
		mockVerifier.EXPECT().VerifyVP(vp, true, true, nil).Return(vp.VerifiableCredential, nil)
		mockVCR.EXPECT().Search(gomock.Any(), gomock.Any(), false, nil).Return(vp.VerifiableCredential, nil)

		result, err := newNotary(t, mockVCR, "employeeid", "patientid").VerifyVP(vp, nil)

		require.NoError(t, err)
		assert.Equal(t, contract.Invalid, result.Validity())
		assert.Equal(t, "could not find contract template for language 'NL', type 'PatientLogin' and version 'v1'", result.Reason())
	})

	t.Run("enabled - draw up, sign and verify", func(t *testing.T) {
		ctx := audit.TestContext()
		keyStorage := crypto.NewMemoryStorage()
		keyStore := crypto.NewTestCryptoInstance(keyStorage)
		vcrContext := vcr.NewTestVCRContext(t, keyStore)
		// Set up the organization: DID document, private key and organization credential
		didDocument := did.Document{}
		data, err := os.ReadFile("../selfsigned/test/diddocument.json")
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(data, &didDocument))
		tx := didstore.TestTransaction(didDocument)
		tx.SigningTime = time.Now().Add(-time.Hour)
		require.NoError(t, vcrContext.DIDStore.Add(didDocument, tx))
		data, err = os.ReadFile("../selfsigned/test/private.pem")
		require.NoError(t, err)
		privateKey, err := util.PemToPrivateKey(data)
		require.NoError(t, err)
		require.NoError(t, keyStorage.SavePrivateKey(ctx, didDocument.VerificationMethod[0].ID.String(), privateKey))
		organizationCredential, err := vcrContext.VCR.Issuer().Issue(ctx, vc.VerifiableCredential{
			Context: []ssi.URI{credential.NutsV1ContextURI},
			Type:    []ssi.URI{ssi.MustParseURI("NutsOrganizationCredential")},
			Issuer:  organization.URI(),
			CredentialSubject: []interface{}{credential.NutsOrganizationCredentialSubject{
				ID:           organization.String(),
				Organization: map[string]string{"name": "CareBears", "city": "Caretown"},
			}},
		}, false, false)
		require.NoError(t, err)
		require.NoError(t, vcrContext.VCR.StoreCredential(*organizationCredential, nil))
		instance := NewNotary(Config{ContractValidators: []string{"patientid"}, ContractValidity: time.Hour},
			vcrContext.VCR, vcrContext.KeyResolver, keyStore, jsonld.NewTestJSONLDManager(t), nil)
		require.NoError(t, instance.Configure())

		// Draw up
		template := instance.ContractTemplate("PatientLogin", language, version)
		require.NotNil(t, template)
		drawnUpContract, err := instance.DrawUpContract(ctx, *template, organization, time.Now(), 0, nil)
		require.NoError(t, err)
		assert.Contains(t, drawnUpContract.RawContractText, "NL:PatientLogin:v1 Ik verklaar gegevens op te halen namens CareBears te Caretown.")

		// Sign
		session, err := instance.CreateSigningSession(services.CreateSessionRequest{
			SigningMeans: "patientid",
			Message:      drawnUpContract.RawContractText,
			Params:       patientParams,
		})
		require.NoError(t, err)
		status, err := instance.SigningSessionStatus(ctx, session.SessionID())
		require.NoError(t, err)
		assert.Equal(t, "completed", status.Status())
		vp, err := status.VerifiablePresentation()
		require.NoError(t, err)
		require.NotNil(t, vp)

		// Verify, after sending it to another node
		data, err = json.Marshal(vp)
		require.NoError(t, err)
		receivedVP := vc.VerifiablePresentation{}
		require.NoError(t, json.Unmarshal(data, &receivedVP))
		result, err := instance.VerifyVP(receivedVP, nil)
		require.NoError(t, err)
		assert.Empty(t, result.Reason())
		assert.Equal(t, contract.Valid, result.Validity())
		assert.Equal(t, "NutsPatientPresentation", result.VPType())
		assert.Equal(t, "CareBears", result.ContractAttribute(contract.LegalEntityAttr))
		assert.Equal(t, "Caretown", result.ContractAttribute(contract.LegalEntityCityAttr))
		assert.Equal(t, "123", result.DisclosedAttribute(services.UsernameClaim))
		assert.Equal(t, "patient", result.DisclosedAttribute(services.UserRoleClaim))
	})
}

func TestContract_VerifyVP(t *testing.T) {
	rawVP := vc.VerifiablePresentation{
		Type: []ssi.URI{vc.VerifiablePresentationTypeV1URI(), ssi.MustParseURI("bar")},
	}
	t.Run("ok - valid VP", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockVerifier := services.NewMockContractNotary(ctrl)
		mockVerifier.EXPECT().VerifyVP(rawVP, nil).Return(services.TestVPVerificationResult{Val: contract.Valid}, nil)
		validator := notary{verifiers: map[string]contract.VPVerifier{"bar": mockVerifier}}

		validationResult, err := validator.VerifyVP(rawVP, nil)

		require.NoError(t, err)
		require.NotNil(t, validationResult)
		assert.Equal(t, contract.Valid, validationResult.Validity())
	})

	t.Run("nok - unknown VerifiablePresentation", func(t *testing.T) {
		validator := notary{}

		validationResult, err := validator.VerifyVP(rawVP, nil)

		assert.Nil(t, validationResult)
		assert.EqualError(t, err, "unknown VerifiablePresentation type: bar")
	})

	t.Run("nok - missing custom type", func(t *testing.T) {
		validator := notary{}
		rawVP := vc.VerifiablePresentation{
			Type: []ssi.URI{vc.VerifiablePresentationTypeV1URI()},
		}

		validationResult, err := validator.VerifyVP(rawVP, nil)

		assert.Nil(t, validationResult)
		assert.EqualError(t, err, "unprocessable VerifiablePresentation, exactly 1 custom type is expected")
	})
}

func TestContract_SigningSessionStatus(t *testing.T) {
	ctx := context.Background()

	t.Run("ok - valid session", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		sessionID := "123"

		mockSigner := contract.NewMockSigner(ctrl)
		mockSigner.EXPECT().SigningSessionStatus(ctx, sessionID).Return(&contract.MockSigningSessionResult{}, nil)

		validator := notary{signers: map[string]contract.Signer{"bar": mockSigner}}

		signingSessionResult, err := validator.SigningSessionStatus(ctx, sessionID)
		require.NoError(t, err)
		require.NotNil(t, signingSessionResult)
	})

	t.Run("nok - session not found", func(t *testing.T) {
		validator := notary{}
		sessionID := "123"
		signingSesionResult, err := validator.SigningSessionStatus(ctx, sessionID)

		assert.Nil(t, signingSesionResult)
		assert.EqualError(t, err, "session not found")
	})
}

type testContext struct {
	ctrl *gomock.Controller

	signerMock  *contract.MockSigner
	vcr         *vcr.MockVCR
	keyResolver *types.MockKeyResolver
	keyStore    *crypto.MockKeyStore
	notary      notary
}

func buildContext(t *testing.T) *testContext {
	ctrl := gomock.NewController(t)

	signerMock := contract.NewMockSigner(ctrl)

	signers := map[string]contract.Signer{}
	signers["irma"] = signerMock

	ctx := &testContext{
		ctrl:        ctrl,
		vcr:         vcr.NewMockVCR(ctrl),
		keyResolver: types.NewMockKeyResolver(ctrl),
		keyStore:    crypto.NewMockKeyStore(ctrl),
		signerMock:  signerMock,
	}

	notary := notary{
		keyResolver:     ctx.keyResolver,
		privateKeyStore: ctx.keyStore,
		vcr:             ctx.vcr,
		signers:         signers,
		config: Config{
			ContractValidity: 15 * time.Minute,
		},
		jsonldManager: jsonld.NewTestJSONLDManager(t),
	}

	ctx.notary = notary

	return ctx
}
