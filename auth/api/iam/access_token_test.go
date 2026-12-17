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

package iam

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccessToken_dpopThumbprint(t *testing.T) {
	proof, _, expected := newSignedTestDPoP()
	// unmarshal the token in the ways that are used for basic and extended introspection
	thumbprints := func(t *testing.T, token AccessToken) (string, string) {
		data, err := json.Marshal(token)
		require.NoError(t, err)
		var full, basic AccessToken
		require.NoError(t, json.Unmarshal(data, &full))
		require.NoError(t, json.Unmarshal(data, (*accessTokenWithoutPresentations)(&basic)))
		fullThumbprint, err := full.dpopThumbprint()
		require.NoError(t, err)
		basicThumbprint, err := basic.dpopThumbprint()
		require.NoError(t, err)
		return fullThumbprint, basicThumbprint
	}
	t.Run("stored thumbprint", func(t *testing.T) {
		full, basic := thumbprints(t, AccessToken{DPoP: proof, DPoPThumbprint: expected})
		assert.Equal(t, expected, full)
		assert.Equal(t, expected, basic)
	})
	t.Run("token stored by a previous version, without thumbprint", func(t *testing.T) {
		full, basic := thumbprints(t, AccessToken{DPoP: proof})
		assert.Equal(t, expected, full)
		assert.Equal(t, expected, basic)
	})
	t.Run("bearer token", func(t *testing.T) {
		full, basic := thumbprints(t, AccessToken{})
		assert.Empty(t, full)
		assert.Empty(t, basic)
	})
	t.Run("invalid proof without thumbprint is an error", func(t *testing.T) {
		var token AccessToken
		assert.Error(t, json.Unmarshal([]byte(`{"dpop":"invalid"}`), (*accessTokenWithoutPresentations)(&token)))
	})
}
