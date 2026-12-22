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
	"errors"
)

// VerifiablePresentationType is the patient verifiable presentation type
const VerifiablePresentationType = "NutsPatientPresentation"

// ContractFormat is the contract format type.
// This means is deprecated: it only exists for existing integrations and must not be used for new ones.
const ContractFormat = "patientid"

// SessionStore holds the sessions of which the result has not been retrieved yet.
type SessionStore interface {
	// Store adds a session.
	Store(sessionID string, session Session)
	// Take returns the session and removes it from the store. It returns false if the session doesn't exist.
	Take(sessionID string) (Session, bool)
}

// SessionCompleted is the status of every session: the user accepted the contract before the session was started
const SessionCompleted = "completed"

type verificationError struct {
	err error
}

func (v verificationError) Error() string {
	return v.err.Error()
}

func (v verificationError) Is(other error) bool {
	_, is := other.(verificationError)
	return is
}

func newVerificationError(error string) error {
	return verificationError{err: errors.New(error)}
}
