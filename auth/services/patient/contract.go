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

import "github.com/nuts-foundation/nuts-node/v5/auth/contract"

// ContractType is the type of the contract a patient accepts.
const ContractType contract.Type = "PatientLogin"

// ContractTemplates contains the templates of the contracts that can be signed with this means.
// They're not part of contract.StandardContractTemplates: they can only be used with this means, and only when it's enabled.
var ContractTemplates = contract.TemplateStore{
	"NL": {ContractType: {
		"v1": &contract.Template{
			Type:               ContractType,
			Version:            "v1",
			Language:           "NL",
			Locale:             "nl_NL",
			SignerAttributes:   contract.StandardSignerAttributes,
			Template:           `NL:PatientLogin:v1 Ik verklaar gegevens op te halen namens {{{` + contract.LegalEntityAttr + `}}} te {{{` + contract.LegalEntityCityAttr + `}}}. Deze verklaring is geldig van {{` + contract.ValidFromAttr + `}} tot {{` + contract.ValidToAttr + `}}.`,
			TemplateAttributes: []string{contract.LegalEntityAttr, contract.LegalEntityCityAttr, contract.ValidFromAttr, contract.ValidToAttr},
			Regexp:             `NL:PatientLogin:v1 Ik verklaar gegevens op te halen namens (.+) te (.+). Deze verklaring is geldig van (.+) tot (.+).`,
		},
	}},
}
