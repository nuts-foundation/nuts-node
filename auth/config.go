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
	"regexp"

	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/auth/services"
	"github.com/nuts-foundation/nuts-node/v5/auth/services/dummy"
	"github.com/nuts-foundation/nuts-node/v5/auth/services/selfsigned"
	"github.com/nuts-foundation/nuts-node/v5/auth/services/uzi"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
)

// Config holds all the configuration params
type Config struct {
	Irma                IrmaConfig `koanf:"irma"`
	HTTPTimeout         int        `koanf:"http.timeout"`
	PublicURL           string     `koanf:"publicurl"`
	ClockSkew           int        `koanf:"clockskew"`
	ContractValidators  []string   `koanf:"contractvalidators"`
	AccessTokenLifeSpan int        `koanf:"accesstokenlifespan"`
	// RequesterIssuedCredentials lists the credential types that a requester may issue to the authorizer
	// and present in an access token request.
	// Deprecated setting: it only exists for existing integrations and must not be used for new ones.
	RequesterIssuedCredentials []string `koanf:"requesterissuedcredentials"`
}

type IrmaConfig struct {
	SchemeManager     string `koanf:"schememanager"`
	AutoUpdateSchemas bool   `koanf:"autoupdateschemas"`
}

// DefaultConfig returns an instance of Config with the default values.
func DefaultConfig() Config {
	return Config{
		Irma: IrmaConfig{
			SchemeManager:     "pbdf",
			AutoUpdateSchemas: true,
		},
		HTTPTimeout: 30,
		ClockSkew:   5000,
		ContractValidators: []string{
			string(services.IrmaFormat),
			uzi.ContractFormat,
			dummy.ContractFormat,
			selfsigned.ContractFormat,
		},
		AccessTokenLifeSpan:        60, // seconds, as specced in RFC003
		RequesterIssuedCredentials: []string{},
	}
}

// credentialTypeName matches the short name of a credential type, as opposed to an IRI.
var credentialTypeName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// validateRequesterIssuedCredentials checks that RequesterIssuedCredentials only contains names of credential types that may be listed.
func (c Config) validateRequesterIssuedCredentials() error {
	for _, credentialType := range c.RequesterIssuedCredentials {
		switch credentialType {
		case vc.VerifiableCredentialType, credential.NutsAuthorizationCredentialType, credential.NutsOrganizationCredentialType:
			return fmt.Errorf("invalid auth.requesterissuedcredentials: '%s' can't be listed", credentialType)
		}
		if !credentialTypeName.MatchString(credentialType) {
			return fmt.Errorf("invalid auth.requesterissuedcredentials: '%s' is not the name of a credential type (only letters, digits, '-' and '_' are allowed)", credentialType)
		}
	}
	return nil
}
