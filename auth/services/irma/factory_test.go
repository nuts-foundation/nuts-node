/*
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
 *
 */

package irma

import (
	"github.com/stretchr/testify/require"
	"os"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

func TestGetIrmaServer(t *testing.T) {
	validatorConfig := Config{
		IrmaConfigPath:        "../../../development/irma",
		IrmaSchemeManager:     "empty",
		AutoUpdateIrmaSchemas: false,
	}

	t.Run("when the config in initialized, the server can be fetched", func(t *testing.T) {
		irmaConfig, err := getIrmaConfig(validatorConfig)
		require.NoError(t, err)
		irmaServer, err := getIrmaServer(validatorConfig, irmaConfig)
		require.NoError(t, err)
		assert.NotNil(t, irmaServer, "expected an IRMA server instance")
	})

	// Check if the fix for https://github.com/privacybydesign/irmago/issues/139 works
	t.Run("it removes leftover scheme dirs", func(t *testing.T) {
		dirname, err := os.MkdirTemp(validatorConfig.IrmaConfigPath, "tempscheme")
		require.NoError(t, err)
		defer func() { os.RemoveAll(dirname) }()
		_, err = getIrmaConfig(validatorConfig)
		require.NoError(t, err)
	})
}

func TestIrmaLogLevel(t *testing.T) {
	assert.Equal(t, 0, irmaLogLevel(&logrus.Logger{Level: logrus.InfoLevel}))
	assert.Equal(t, 1, irmaLogLevel(&logrus.Logger{Level: logrus.DebugLevel}))
	assert.Equal(t, 2, irmaLogLevel(&logrus.Logger{Level: logrus.TraceLevel}))
}

func TestNewSignerAndVerifier(t *testing.T) {
	signer, verifier, err := NewSignerAndVerifier(Config{
		IrmaConfigPath:        "../../../development/irma",
		IrmaSchemeManager:     "empty",
		AutoUpdateIrmaSchemas: false,
		Production:            false,
		CORSOrigin:            []string{"*"},
	})
	require.NoError(t, err)
	assert.NotNil(t, signer)
	assert.NotNil(t, verifier)
	assert.Equal(t, []string{"*"}, signer.cors)
	assert.False(t, verifier.strictMode)

	t.Run("production mode enables strict mode on the verifier", func(t *testing.T) {
		_, verifier, err := NewSignerAndVerifier(Config{
			IrmaConfigPath:        "../../../development/irma",
			IrmaSchemeManager:     "empty",
			AutoUpdateIrmaSchemas: false,
			Production:            true,
			PublicURL:             "https://example.com",
		})
		require.NoError(t, err)
		assert.True(t, verifier.strictMode)
	})
}
