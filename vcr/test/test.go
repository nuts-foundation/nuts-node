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

package test

import (
	"crypto"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/audit"
	nutsCrypto "github.com/nuts-foundation/nuts-node/v6/crypto"
	"github.com/nuts-foundation/nuts-node/v6/crypto/jwx"
	"github.com/nuts-foundation/nuts-node/v6/storage/orm"
	"github.com/nuts-foundation/nuts-node/v6/vcr/signature/proof"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

// CreateJWTPresentation creates a JWT presentation with the given subject DID and credentials.
func CreateJWTPresentation(t *testing.T, subjectDID did.DID, tokenVisitor func(token jwt.Token), credentials ...vc.VerifiableCredential) (vc.VerifiablePresentation, crypto.PublicKey) {
	headers := map[string]any{jws.TypeKey: "JWT"}
	kid := subjectDID.String() + "#1"
	claims := map[string]interface{}{
		jwt.SubjectKey:    subjectDID.String(),
		jwt.JwtIDKey:      subjectDID.String() + "#" + uuid.NewString(),
		jwt.NotBeforeKey:  time.Now().Unix(),
		jwt.ExpirationKey: time.Now().Add(5 * time.Second).Unix(),
		"nonce":           nutsCrypto.GenerateNonce(),
		"vp": vc.VerifiablePresentation{
			Context:              []ssi.URI{vc.VCContextV1URI()},
			Type:                 []ssi.URI{vc.VerifiablePresentationTypeV1URI()},
			VerifiableCredential: credentials,
		},
	}
	unsignedToken := jwt.New()
	for k, v := range claims {
		require.NoError(t, unsignedToken.Set(k, v))
	}
	if tokenVisitor != nil {
		tokenVisitor(unsignedToken)
	}
	keyStore := nutsCrypto.NewMemoryCryptoInstance(t)
	_, key, err := keyStore.New(audit.TestContext(), nutsCrypto.StringNamingFunc(kid), orm.AssertionKeyUsage())
	require.NoError(t, err)
	claims, err = jwx.ClaimsAsMap(unsignedToken)
	require.NoError(t, err)
	signedToken, err := keyStore.SignJWT(audit.TestContext(), claims, headers, kid)
	result, err := vc.ParseVerifiablePresentation(signedToken)
	require.NoError(t, err)
	return *result, key
}

// CreateJSONLDPresentation creates a JSON-LD presentation with the given subject DID and credentials.
// The presentation is not actually signed.
func CreateJSONLDPresentation(t *testing.T, subjectDID did.DID, visitor func(presentation *vc.VerifiablePresentation), verifiableCredential ...vc.VerifiableCredential) vc.VerifiablePresentation {
	id := ssi.MustParseURI(subjectDID.String() + "#" + uuid.NewString())
	exp := time.Now().Add(5 * time.Second)
	nonce := nutsCrypto.GenerateNonce()
	vp := vc.VerifiablePresentation{
		ID:                   &id,
		VerifiableCredential: verifiableCredential,
		Proof: []interface{}{
			proof.LDProof{
				Type:               ssi.JsonWebSignature2020,
				VerificationMethod: ssi.MustParseURI(subjectDID.String() + "#1"),
				ProofOptions: proof.ProofOptions{
					Created: time.Now(),
					Expires: &exp,
					Nonce:   &nonce,
				},
			},
		},
	}
	if visitor != nil {
		visitor(&vp)
	}
	return ParsePresentation(t, vp)
}

// LDProofVisitor is a util function that creates a visitor for CreateJSONLDPresentation to easily modify the LinkedData proof.
func LDProofVisitor(visitor func(proof *proof.LDProof)) func(*vc.VerifiablePresentation) {
	return func(presentation *vc.VerifiablePresentation) {
		ldProof := presentation.Proof[0].(proof.LDProof)
		visitor(&ldProof)
		presentation.Proof[0] = ldProof
	}
}

// ParsePresentation marshals the given presentation and parses it again, to make sure the format property is set correctly.
func ParsePresentation(t *testing.T, presentation vc.VerifiablePresentation) vc.VerifiablePresentation {
	data, err := presentation.MarshalJSON()
	require.NoError(t, err)
	result, err := vc.ParseVerifiablePresentation(string(data))
	require.NoError(t, err)
	return *result
}
