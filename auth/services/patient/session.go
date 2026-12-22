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
	"encoding/json"

	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
)

type signingSessionResult struct {
	id                     string
	status                 string
	request                string
	verifiablePresentation *vc.VerifiablePresentation
}

func (s signingSessionResult) Status() string {
	return s.status
}

func (s signingSessionResult) VerifiablePresentation() (*vc.VerifiablePresentation, error) {
	return s.verifiablePresentation, nil
}

type sessionPointer struct {
	sessionID string
}

func (s sessionPointer) SessionID() string {
	return s.sessionID
}

func (s sessionPointer) Payload() []byte {
	return []byte{}
}

func (s sessionPointer) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		SessionID string `json:"sessionID"`
	}{SessionID: s.sessionID})
}

// Session contains the contract text that was accepted, and the data for the credential
type Session struct {
	Contract              string
	ReferringOrganization string
	Patient               Patient
}

func (s Session) CredentialSubject() []interface{} {
	subject := PatientIdentityCredentialSubject{
		BaseCredentialSubject: credential.BaseCredentialSubject{
			ID: s.ReferringOrganization,
		},
		Type: "Organization",
		Member: PatientIdentityCredentialMember{
			Identifier: s.Patient.Identifier,
			Member: PatientIdentityCredentialMemberMember{
				FamilyName: s.Patient.FamilyName,
				Initials:   s.Patient.Initials,
				Type:       "Patient",
			},
		},
	}
	data, _ := json.Marshal(subject)
	result := map[string]interface{}{}
	_ = json.Unmarshal(data, &result)
	return []interface{}{result}
}

type Patient struct {
	Identifier string
	Initials   string
	FamilyName string
}

type PatientIdentityCredentialSubject struct {
	credential.BaseCredentialSubject
	Type   string                          `json:"type"`
	Member PatientIdentityCredentialMember `json:"member"`
}

type PatientIdentityCredentialMember struct {
	Identifier string                                `json:"identifier"`
	Member     PatientIdentityCredentialMemberMember `json:"member"`
}

type PatientIdentityCredentialMemberMember struct {
	Initials   string `json:"initials"`
	FamilyName string `json:"familyName"`
	Type       string `json:"type"`
}
