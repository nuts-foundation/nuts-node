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
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/auth/contract"
	"github.com/nuts-foundation/nuts-node/v5/auth/services"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v5/vcr/holder"
	"github.com/nuts-foundation/nuts-node/v5/vcr/signature/proof"
)

const credentialType = "NutsPatientCredential"

// signer implements the contract.Signer interface
type signer struct {
	store SessionStore
	vcr   vcr.VCR
	// signingDuration is the time after which the session expires
	signingDuration time.Duration
}

// NewSigner returns an initialized patient identity contract signer
func NewSigner(vcr vcr.VCR) contract.Signer {
	return &signer{
		// NewMemorySessionStore returns an initialized SessionStore
		store:           NewMemorySessionStore(),
		vcr:             vcr,
		signingDuration: 10 * time.Minute,
	}
}

// SigningSessionStatus returns the status of a signing session, with the VerifiablePresentation.
// The session is completed when it's started. It's removed here, so the result can only be retrieved once.
func (v *signer) SigningSessionStatus(ctx context.Context, sessionID string) (contract.SigningSessionResult, error) {
	s, ok := v.store.Take(sessionID)
	if !ok {
		return nil, services.ErrSessionNotFound
	}

	vp, err := v.createVP(ctx, s, time.Now())
	if err != nil {
		return nil, fmt.Errorf("failed to create VerifiablePresentation: %w", err)
	}

	return signingSessionResult{
		id:                     sessionID,
		status:                 SessionCompleted,
		request:                s.Contract,
		verifiablePresentation: vp,
	}, nil
}

// createVP creates a VerifiablePresentation for the given session
func (v *signer) createVP(ctx context.Context, s Session, issuanceDate time.Time) (*vc.VerifiablePresentation, error) {
	issuerID, err := did.ParseDID(s.ReferringOrganization)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer DID: %w", err)
	}

	expirationData := issuanceDate.Add(24 * time.Hour)
	credentialOptions := vc.VerifiableCredential{
		Context:           []ssi.URI{credential.NutsV1ContextURI},
		Type:              []ssi.URI{ssi.MustParseURI(credentialType)},
		Issuer:            issuerID.URI(),
		IssuanceDate:      issuanceDate,
		ExpirationDate:    &expirationData,
		CredentialSubject: s.CredentialSubject(),
	}
	verifiableCredential, err := v.vcr.Issuer().IssueUnstored(ctx, credentialOptions)
	if err != nil {
		return nil, fmt.Errorf("issue VC failed: %w", err)
	}
	presentationOptions := holder.PresentationOptions{
		AdditionalContexts: []ssi.URI{credential.NutsV1ContextURI},
		AdditionalTypes:    []ssi.URI{ssi.MustParseURI(VerifiablePresentationType)},
		ProofOptions: proof.ProofOptions{
			Created:      issuanceDate,
			Challenge:    &s.Contract,
			ProofPurpose: proof.AuthenticationProofPurpose,
		},
	}
	return v.vcr.Holder().BuildVP(ctx, []vc.VerifiableCredential{*verifiableCredential}, presentationOptions, issuerID, true)
}

// Start does nothing: every session is removed when it expires.
func (v *signer) Start(_ context.Context) {}

func (v *signer) StartSigningSession(userContract contract.Contract, params map[string]interface{}) (contract.SessionPointer, error) {
	// check the session params first to provide the user with feedback if something is missing
	if err := checkSessionParams(params); err != nil {
		return nil, services.InvalidContractRequestError{Message: fmt.Errorf("invalid session params: %w", err)}
	}

	const randomByteCount = 16
	sessionBytes := make([]byte, randomByteCount)
	count, err := rand.Reader.Read(sessionBytes)
	if err != nil || count != randomByteCount {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}

	sessionID := hex.EncodeToString(sessionBytes)
	// checkSessionParams checked the types
	patient := params["patient"].(map[string]interface{})
	referringOrganizationDID, err := did.ParseDID(params["referringOrganization"].(string))
	if err != nil {
		return nil, fmt.Errorf("failed to parse referringOrganization param as DID: %w", err)
	}
	v.store.Store(sessionID, Session{
		Contract:              userContract.RawContractText,
		ReferringOrganization: referringOrganizationDID.String(),
		Patient: Patient{
			Identifier: patient["identifier"].(string),
			Initials:   patient["initials"].(string),
			FamilyName: patient["familyName"].(string),
		},
	})
	// remove the session if the result isn't retrieved in time
	time.AfterFunc(v.signingDuration, func() {
		v.store.Take(sessionID)
	})

	return sessionPointer{
		sessionID: sessionID,
	}, nil
}

// checkSessionParams checks for the following structure:
//
//	{
//	  "referringOrganization":"did:123",
//	  "patient": {
//	    "identifier": "481",
//	    "initials": "J",
//	    "familyName": "van Dijk"
//	  }
//	}
func checkSessionParams(params map[string]interface{}) error {
	referringOrganization, ok := params["referringOrganization"]
	if !ok {
		return fmt.Errorf("missing referring organization")
	}
	if _, ok = referringOrganization.(string); !ok {
		return fmt.Errorf("referring organization should be a string")
	}
	patient, ok := params["patient"]
	if !ok {
		return fmt.Errorf("missing patient")
	}
	patientMap, ok := patient.(map[string]interface{})
	if !ok {
		return fmt.Errorf("patient should be an object")
	}
	identifier, _ := patientMap["identifier"].(string)
	if len(identifier) == 0 {
		return fmt.Errorf("missing/invalid patient identifier")
	}
	initials, _ := patientMap["initials"].(string)
	if len(initials) == 0 {
		return fmt.Errorf("missing/invalid patient initials")
	}
	familyName, _ := patientMap["familyName"].(string)
	if len(familyName) == 0 {
		return fmt.Errorf("missing/invalid patient familyName")
	}
	return nil
}
