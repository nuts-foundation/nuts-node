/*
 * Copyright (C) 2022 Nuts community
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

package verifier

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nuts-foundation/nuts-node/v6/pki"
	"github.com/nuts-foundation/nuts-node/v6/vcr/revocation"

	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/jsonld"
	"github.com/nuts-foundation/nuts-node/v6/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v6/vcr/log"
	"github.com/nuts-foundation/nuts-node/v6/vcr/signature"
	"github.com/nuts-foundation/nuts-node/v6/vcr/signature/proof"
	"github.com/nuts-foundation/nuts-node/v6/vcr/trust"
	"github.com/nuts-foundation/nuts-node/v6/vcr/types"
	"github.com/nuts-foundation/nuts-node/v6/vdr/resolver"
)

const (
	maxSkew = 5 * time.Second
)

var errVerificationMethodNotOfIssuer = newVerificationError("verification method is not of issuer")

// verifier implements the Verifier interface.
// It implements the generic methods for verifying verifiable credentials and verifiable presentations.
// It does not know anything about the semantics of a credential. It should support a wide range of types.
type verifier struct {
	didResolver   resolver.DIDResolver
	keyResolver   resolver.KeyResolver
	jsonldManager jsonld.JSONLD
	store         Store
	trustConfig   *trust.Config
	signatureVerifier
	credentialStatus revocation.StatusList2021Verifier
	pkiValidator     pki.Validator
}

// VerificationError is used to describe a VC/VP verification failure.
type VerificationError struct {
	Msg  string
	Args []interface{}
}

// Is checks whether the given error is a VerificationError as well.
func (e VerificationError) Is(other error) bool {
	_, is := other.(VerificationError)
	return is
}

func newVerificationError(msg string, args ...interface{}) error {
	return VerificationError{Msg: msg, Args: args}
}

func ToVerificationError(cause error) error {
	return VerificationError{Msg: cause.Error()}
}

func (e VerificationError) Error() string {
	const msg = "presentation(s) or credential(s) verification failed"
	if e.Msg == "" {
		return msg
	}
	return fmt.Errorf(msg+": "+e.Msg, e.Args...).Error()
}

// NewVerifier creates a new instance of the verifier. It needs a key resolver for validating signatures.
func NewVerifier(store Store, didResolver resolver.DIDResolver, keyResolver resolver.KeyResolver, jsonldManager jsonld.JSONLD, trustConfig *trust.Config, credentialStatus *revocation.StatusList2021, pkiValidator pki.Validator) Verifier {
	v := &verifier{store: store, didResolver: didResolver, keyResolver: keyResolver, jsonldManager: jsonldManager, trustConfig: trustConfig,
		signatureVerifier: signatureVerifier{
			keyResolver:   keyResolver,
			jsonldManager: jsonldManager,
		},
		credentialStatus: credentialStatus,
		pkiValidator:     pkiValidator,
	}
	credentialStatus.VerifySignature = v.VerifySignature
	return v
}

// Verify implements the verify interface.
// It currently checks if the credential has the required fields and values, if it is valid at the given time and optional the signature.
func (v verifier) Verify(credentialToVerify vc.VerifiableCredential, allowUntrusted bool, checkSignature bool, validAt *time.Time) error {
	// it must have valid content
	validator := credential.FindValidator(credentialToVerify, v.pkiValidator)
	if err := validator.Validate(credentialToVerify); err != nil {
		return err
	}
	// We only accept VCs with at most 2 types: "VerifiableCredential" and a specific type
	// The Validate above already checks "VerifiableCredential" is one of them
	// This is a custom requirement
	if len(credentialToVerify.Type) > 2 {
		return errors.New("verifiable credential must list at most 2 types")
	}

	// Check revocation status
	rev, err := v.GetRevocation(credentialToVerify)
	if err != nil {
		// soft fail, only return an error when revocation is confirmed and log everything else
		bs, _ := json.Marshal(credentialToVerify)
		log.Logger().WithError(err).WithField("credential", string(bs)).Info("credential revocation verification failed")
	}
	if rev != nil {
		return types.ErrRevoked
	}
	// Check trust status
	if !allowUntrusted {
		for _, t := range credentialToVerify.Type {
			// Don't need to check type "VerifiableCredential"
			if t.String() == verifiableCredentialType {
				continue
			}
			if !v.trustConfig.IsTrusted(t, credentialToVerify.Issuer) {
				return types.ErrUntrusted
			}
		}
	}

	// Check issuance/expiration time of the credential
	// if the signing key is valid at the given time is checked during signature verification
	validAtNotNil := time.Now()
	if validAt != nil {
		validAtNotNil = *validAt
	}
	if !credentialToVerify.ValidAt(validAtNotNil, maxSkew) {
		return types.ErrCredentialNotValidAtTime
	}
	// Check the credential's content (required properties, conflicting JWT claims, embedded proof dates)
	if err := credentialToVerify.Validate(vc.WithValidAt(validAtNotNil, maxSkew)); err != nil {
		return err
	}

	// Check signature
	if checkSignature {
		issuerDID, err := did.ParseDID(credentialToVerify.Issuer.String())
		if err != nil {
			return fmt.Errorf("could not parse issuer DID: %w", err)
		}
		metadata := resolver.ResolveMetadata{ResolveTime: validAt, AllowDeactivated: false}
		rawJwt := credentialToVerify.Raw()
		if rawJwt != "" {
			headers, err := ExtractProtectedHeaders(rawJwt)
			if err != nil {
				return err
			}
			metadata.JwtProtectedHeaders = headers

		}
		_, _, err = v.didResolver.Resolve(*issuerDID, &metadata)
		if err != nil {
			return fmt.Errorf("could not validate issuer: %w", err)
		}
		return v.VerifySignature(credentialToVerify, validAt)
	}

	return nil
}

func (v *verifier) IsRevoked(credentialID ssi.URI) (bool, error) {
	_, err := v.store.GetRevocations(credentialID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (v *verifier) GetRevocation(cred vc.VerifiableCredential) (*credential.Revocation, error) {
	if cred.ID != nil {
		var rev []*credential.Revocation
		rev, err := v.store.GetRevocations(*cred.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			// revocation check error
			return nil, err
		}
		if len(rev) > 0 {
			// revoked
			return rev[0], nil
		}
	}
	// Check the credentialStatus if the credential is revoked
	err := v.credentialStatus.Verify(cred)
	if errors.Is(err, types.ErrRevoked) {
		// revoked
		return &credential.Revocation{
			Issuer:  cred.Issuer,
			Subject: *cred.ID,
		}, nil
	} else if err != nil {
		// revocation check error
		return nil, err
	}
	// no revocation found
	return nil, nil
}

func (v *verifier) RegisterRevocation(revocation credential.Revocation) error {
	asBytes, _ := json.Marshal(revocation)
	document := proof.SignedDocument{}
	if err := json.Unmarshal(asBytes, &document); err != nil {
		return err
	}

	if err := credential.ValidateRevocation(revocation); err != nil {
		return err
	}

	// Revocation issuer must be the same as credential issuer
	// Subject contains the credential ID
	subject := revocation.Subject.String()
	// The first part before the # is the credentialIssuer
	subjectIssuer := strings.Split(subject, "#")[0]
	// Check if the revocation issuer is the same as the credential issuer
	if subjectIssuer != revocation.Issuer.String() {
		return errors.New("issuer of revocation is not the same as issuer of credential")
	}

	// Check if the key used to sign the revocation belongs to the revocation issuer
	vm := revocation.Proof.VerificationMethod.String()
	vmIssuer := strings.Split(vm, "#")[0]
	if vmIssuer != revocation.Issuer.String() {
		return errVerificationMethodNotOfIssuer
	}
	metadata := &resolver.ResolveMetadata{
		ResolveTime: &revocation.Date,
	}
	pk, err := v.keyResolver.ResolveKeyByID(revocation.Proof.VerificationMethod.String(), metadata, resolver.NutsSigningKeyType)
	if err != nil {
		return fmt.Errorf("unable to resolve key for revocation: %w", err)
	}

	ldProof := proof.LDProof{}
	if err := document.UnmarshalProofValue(&ldProof); err != nil {
		return err
	}
	err = ldProof.Verify(document.DocumentWithoutProof(), signature.JSONWebSignature2020{ContextLoader: v.jsonldManager.DocumentLoader()}, pk)
	if err != nil {
		return fmt.Errorf("unable to verify revocation signature: %w", err)
	}

	if err := v.store.StoreRevocation(revocation); err != nil {
		return fmt.Errorf("unable to store revocation: %w", err)
	}
	return nil
}

func (v verifier) VerifyVP(vp vc.VerifiablePresentation, verifyVCs bool, allowUntrustedVCs bool, validAt *time.Time) ([]vc.VerifiableCredential, error) {
	return v.doVerifyVP(&v, vp, verifyVCs, allowUntrustedVCs, validAt)
}

// doVerifyVP delegates VC verification to the supplied Verifier, to aid unit testing.
func (v verifier) doVerifyVP(vcVerifier Verifier, presentation vc.VerifiablePresentation, verifyVCs bool, allowUntrustedVCs bool, validAt *time.Time) ([]vc.VerifiableCredential, error) {
	// custom requirement: credentials may only be presented by subject
	subjectDID, err := credential.PresenterIsCredentialSubject(presentation)
	if err != nil {
		return nil, newVerificationError("presenter is credential subject: %w", err)
	} else if subjectDID == nil && len(presentation.VerifiableCredential) > 0 {
		return nil, newVerificationError("credential(s) must be presented by subject")
	}

	// we only support presenter = holder = credential subject.
	// Check optional holder property (required for self-attesting VCs)
	if subjectDID != nil && presentation.Holder != nil && presentation.Holder.String() != subjectDID.String() {
		return nil, newVerificationError("presentation holder must equal credential subject")
	}

	// Check the presentation's content (required properties, conflicting JWT claims, validity at the given time).
	// The credentials are validated by Verify when verifyVCs is true.
	validAtNotNil := time.Now()
	if validAt != nil {
		validAtNotNil = *validAt
	}
	presentationWithoutCredentials := presentation
	presentationWithoutCredentials.VerifiableCredential = nil
	if err = presentationWithoutCredentials.Validate(vc.WithValidAt(validAtNotNil, maxSkew)); err != nil {
		return nil, newVerificationError("%w", err)
	}

	// check signature
	err = v.signatureVerifier.VerifyVPSignature(presentation, validAt)
	if err != nil {
		return nil, err
	}

	if verifyVCs {
		for _, current := range presentation.VerifiableCredential {
			checkSignature := true
			if presentation.Holder != nil && presentation.Holder.String() == current.Issuer.String() {
				// self-attested VC: https://www.w3.org/TR/vc-data-model-2.0/#presentations-including-holder-claims
				// These don't need a proof, since they're already protected by the VP's proof.
				checkSignature = len(current.Proof) > 0
			}
			err = vcVerifier.Verify(current, allowUntrustedVCs, checkSignature, validAt)
			if err != nil {
				return nil, newVerificationError("invalid VC (id=%s): %w", current.ID, err)
			}
		}
	}

	return presentation.VerifiableCredential, nil
}
