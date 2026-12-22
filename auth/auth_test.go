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

package auth

import (
	"fmt"
	"github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/pki"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/sirupsen/logrus"
	logTest "github.com/sirupsen/logrus/hooks/test"
	"go.uber.org/mock/gomock"
	"reflect"
	"testing"

	"github.com/nuts-foundation/nuts-node/v5/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuth_Configure(t *testing.T) {
	tlsServerConfig := *core.NewServerConfig()
	tlsServerConfig.LegacyTLS.TrustStoreFile = "test/certs/ca.pem"
	tlsServerConfig.LegacyTLS.CertKeyFile = "test/certs/example.com.key"
	tlsServerConfig.LegacyTLS.CertFile = "test/certs/example.com.pem"

	t.Run("ok", func(t *testing.T) {
		config := DefaultConfig()
		config.ContractValidators = []string{"uzi"}
		pkiMock := pki.NewMockProvider(gomock.NewController(t))
		pkiMock.EXPECT().AddTruststore(gomock.Any())   // uzi
		pkiMock.EXPECT().CreateTLSConfig(gomock.Any()) // tlsConfig

		i := NewAuthInstance(config, didstore.NewTestStore(t), vcr.NewTestVCRInstance(t), crypto.NewMemoryCryptoInstance(), nil, nil, pkiMock)

		_ = i.Configure(tlsServerConfig)
	})

	t.Run("error - no publicUrl", func(t *testing.T) {
		authCfg := TestConfig()
		authCfg.Irma.SchemeManager = "pbdf"
		i := testInstance(t, authCfg)
		cfg := core.NewServerConfig()
		cfg.Strictmode = true
		assert.Equal(t, ErrMissingPublicURL, i.Configure(*cfg))
	})

	t.Run("error - IRMA config failure", func(t *testing.T) {
		authCfg := TestConfig()
		authCfg.Irma.SchemeManager = "non-existing"
		i := testInstance(t, authCfg)
		err := i.Configure(tlsServerConfig)
		require.NoError(t, err)
	})

	t.Run("error - IRMA scheme manager not set", func(t *testing.T) {
		authCfg := TestConfig()
		authCfg.Irma.SchemeManager = ""
		i := testInstance(t, authCfg)
		err := i.Configure(tlsServerConfig)
		assert.EqualError(t, err, "IRMA SchemeManager must be set")
	})

	t.Run("error - only 'pbdf' IRMA scheme manager allow in strict mode", func(t *testing.T) {
		authCfg := TestConfig()
		authCfg.Irma.SchemeManager = "demo"
		i := testInstance(t, authCfg)
		serverConfig := core.NewServerConfig()
		serverConfig.Strictmode = true
		err := i.Configure(*serverConfig)
		assert.EqualError(t, err, "in strictmode the only valid irma-scheme-manager is 'pbdf'")
	})

	t.Run("error - TLS required in strict mode", func(t *testing.T) {
		authCfg := TestConfig()
		authCfg.PublicURL = "https://example.com"
		i := testInstance(t, authCfg)
		serverConfig := core.NewServerConfig()
		serverConfig.Strictmode = true
		err := i.Configure(*serverConfig)
		assert.EqualError(t, err, "in strictmode TLS must be enabled")
	})

	t.Run("error - TLS config provider returns error", func(t *testing.T) {
		i := testInstance(t, TestConfig())
		pkiProvider := pki.NewMockProvider(gomock.NewController(t))
		i.pkiProvider = pkiProvider
		pkiProvider.EXPECT().CreateTLSConfig(gomock.Any()).Return(nil, assert.AnError)
		err := i.Configure(tlsServerConfig)
		assert.ErrorIs(t, err, assert.AnError)
	})

	t.Run("ok - requester issued credentials", func(t *testing.T) {
		authCfg := TestConfig()
		authCfg.RequesterIssuedCredentials = []string{"ExampleCredential", "Other-Example_Credential2"}
		i := testInstance(t, authCfg)
		logHook := captureLogs(t)

		require.NoError(t, i.Configure(tlsServerConfig))

		// The authorization server doesn't expose the list, so read its field to check that the setting is passed on.
		listed := reflect.ValueOf(i.AuthzServer()).Elem().FieldByName("requesterIssuedCredentials")
		assert.Equal(t, "[ExampleCredential Other-Example_Credential2]", fmt.Sprint(listed))
		assert.Contains(t, logMessages(logHook), requesterIssuedCredentialsWarning)
	})

	t.Run("ok - no deprecation warning without requester issued credentials", func(t *testing.T) {
		i := testInstance(t, TestConfig())
		logHook := captureLogs(t)

		require.NoError(t, i.Configure(tlsServerConfig))

		assert.NotContains(t, logMessages(logHook), requesterIssuedCredentialsWarning)
	})

	t.Run("error - invalid requester issued credentials", func(t *testing.T) {
		for name, value := range map[string]string{
			"empty":                       "",
			"blank":                       " ",
			"surrounding whitespace":      " ExampleCredential",
			"wildcard":                    "*",
			"full IRI":                    "http://example.org/ExampleCredential",
			"compact IRI":                 "ex:ExampleCredential",
			"VerifiableCredential":        "VerifiableCredential",
			"NutsAuthorizationCredential": "NutsAuthorizationCredential",
			"NutsOrganizationCredential":  "NutsOrganizationCredential",
		} {
			t.Run(name, func(t *testing.T) {
				authCfg := TestConfig()
				// a valid entry doesn't make up for an invalid one
				authCfg.RequesterIssuedCredentials = []string{"ExampleCredential", value}
				i := testInstance(t, authCfg)
				err := i.Configure(tlsServerConfig)
				assert.ErrorContains(t, err, fmt.Sprintf("invalid auth.requesterissuedcredentials: '%s'", value))
			})
		}
	})
}

const requesterIssuedCredentialsWarning = "Deprecated: `auth.requesterissuedcredentials` only exists for existing integrations and isn't supported in v6"

// captureLogs records what is logged during the test.
func captureLogs(t *testing.T) *logTest.Hook {
	hook := new(logTest.Hook)
	previous := logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{})
	logrus.AddHook(hook)
	t.Cleanup(func() {
		logrus.StandardLogger().ReplaceHooks(previous)
	})
	return hook
}

func logMessages(hook *logTest.Hook) []string {
	var messages []string
	for _, entry := range hook.AllEntries() {
		messages = append(messages, entry.Message)
	}
	return messages
}

func TestAuth_Name(t *testing.T) {
	assert.Equal(t, "Auth", (&Auth{}).Name())
}

func TestAuth_Config(t *testing.T) {
	assert.Equal(t, Config{}, *(&Auth{}).Config().(*Config))
}
