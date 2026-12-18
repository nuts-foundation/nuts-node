/*
 * Copyright (C) 2026 Nuts community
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
	"testing"
	"time"

	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/stretchr/testify/assert"
)

func TestCredentialHelpers_Validate(t *testing.T) {
	validate := vc.WithValidAt(time.Now(), 5*time.Second)
	t.Run("ValidX509Credential", func(t *testing.T) {
		assert.NoError(t, ValidX509Credential(t).Validate(validate))
	})
	t.Run("JWTNutsOrganizationCredential", func(t *testing.T) {
		assert.NoError(t, JWTNutsOrganizationCredential(t, did.MustParseDID("did:web:example.com")).Validate(validate))
	})
}
