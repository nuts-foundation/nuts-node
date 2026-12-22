/*
 * Nuts node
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
 */

package oauth

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/jws"
	"github.com/lestrrat-go/jwx/jwt"
	"github.com/nuts-foundation/go-did/did"
	vc2 "github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v5/auth/contract"
	"github.com/nuts-foundation/nuts-node/v5/auth/log"
	"github.com/nuts-foundation/nuts-node/v5/auth/services"
	"github.com/nuts-foundation/nuts-node/v5/core"
	nutsCrypto "github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/didman"
	"github.com/nuts-foundation/nuts-node/v5/jsonld"
	"github.com/nuts-foundation/nuts-node/v5/vcr"
	"github.com/nuts-foundation/nuts-node/v5/vcr/credential"
	"github.com/nuts-foundation/nuts-node/v5/vcr/verifier"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didservice"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/nuts-foundation/nuts-node/v5/vdr/types"
)

const errInvalidIssuerFmt = "invalid jwt.issuer: %w"
const errInvalidIssuerKeyFmt = "invalid jwt.issuer key ID: %w"
const errInvalidSubjectFmt = "invalid jwt.subject: %w"
const errInvalidVCClaim = "invalid jwt.vcs: %w"

const vcClaim = "vcs"
const purposeOfUseClaimDeprecated = "purposeOfUseClaim"
const purposeOfUseClaim = "purposeOfUse"
const userIdentityClaim = "usi"

// RFC003, §5.3 Access token: Tokens MUST NOT be valid for more than 60 seconds.
const secureAccessTokenLifeSpan = time.Minute

var _ AuthorizationServer = (*authzServer)(nil)

// ErrorResponse models an error returned from an OAuth flow according to RFC6749 (https://tools.ietf.org/html/rfc6749#page-45)
type ErrorResponse struct {
	Description error
	Code        string
}

// Error returns the error detail, if any. If there's no detailed error message, it returns a generic error message.
// This aids hiding internal errors from clients.
func (e ErrorResponse) Error() string {
	if e.Description != nil {
		return e.Description.Error()
	}
	return "failed"
}

type authzServer struct {
	vcFinder            vcr.Finder
	vcVerifier          verifier.Verifier
	keyResolver         types.KeyResolver
	privateKeyStore     nutsCrypto.KeyStore
	contractNotary      services.ContractNotary
	serviceResolver     didman.CompoundServiceResolver
	jsonldManager       jsonld.JSONLD
	secureMode          bool
	clockSkew           time.Duration
	accessTokenLifeSpan time.Duration
	// requesterIssuedCredentials lists the credential types that the requester may issue to the authorizer.
	requesterIssuedCredentials []string
}

type validationContext struct {
	rawJwtBearerToken               string
	jwtBearerToken                  jwt.Token
	authorizer                      *did.DID
	kid                             string
	requester                       *did.DID
	requesterOrganizationIdentities []organizationIdentity
	purposeOfUse                    string
	credentialIDs                   []string
	contractVerificationResult      contract.VPVerificationResult
}

type organizationIdentity struct {
	name string
	city string
}

func (c validationContext) userIdentity() (*vc2.VerifiablePresentation, error) {
	claim, ok := c.jwtBearerToken.Get(userIdentityClaim)
	// If no credentials then OK
	if !ok || claim == nil {
		return nil, nil
	}

	// identity should contain a map[string]interface{}, so we just marshal it
	rawVP, _ := json.Marshal(claim)
	vp := vc2.VerifiablePresentation{}
	if err := json.Unmarshal(rawVP, &vp); err != nil {
		return nil, fmt.Errorf("cannot unmarshal identity presentation: %w", err)
	}
	return &vp, nil
}

func (c validationContext) stringVal(claim string) *string {
	val, ok := c.jwtBearerToken.Get(claim)
	if !ok {
		return nil
	}
	stringVal, ok := val.(string)
	if !ok {
		return nil
	}

	return &stringVal
}

func (c validationContext) verifiableCredentials() ([]vc2.VerifiableCredential, error) {
	vcs := make([]vc2.VerifiableCredential, 0)
	claim, ok := c.jwtBearerToken.Get(vcClaim)

	// If no credentials then OK
	if !ok || claim == nil {
		return vcs, nil
	}

	// vcs should contain a slice of map[string]interface{}
	vcMaps, ok := claim.([]interface{})
	if !ok {
		return vcs, errors.New("field does not contain an array of credentials")
	}

	// convert from map to bytes
	rawVCs := make([][]byte, len(vcMaps))
	for i, vcMap := range vcMaps {
		rawVC, _ := json.Marshal(vcMap)
		rawVCs[i] = rawVC
	}

	// filter on authorization credentials
	vcs = make([]vc2.VerifiableCredential, len(rawVCs))
	for i, rawVC := range rawVCs {
		vc := vc2.VerifiableCredential{}
		if err := json.Unmarshal(rawVC, &vc); err != nil {
			return vcs[:0], fmt.Errorf("cannot unmarshal authorization credential: %w", err)
		}
		vcs[i] = vc
	}
	return vcs, nil
}

// NewAuthorizationServer accepts a vendorID, and several Nuts engines and returns an implementation of services.AuthorizationServer
func NewAuthorizationServer(
	store didstore.Store, vcFinder vcr.Finder, vcVerifier verifier.Verifier,
	serviceResolver didman.CompoundServiceResolver, privateKeyStore nutsCrypto.KeyStore,
	contractNotary services.ContractNotary, jsonldManager jsonld.JSONLD, accessTokenLifeSpan time.Duration,
	requesterIssuedCredentials []string) AuthorizationServer {
	return &authzServer{
		keyResolver:                didservice.KeyResolver{Store: store},
		serviceResolver:            serviceResolver,
		contractNotary:             contractNotary,
		jsonldManager:              jsonldManager,
		vcFinder:                   vcFinder,
		vcVerifier:                 vcVerifier,
		privateKeyStore:            privateKeyStore,
		accessTokenLifeSpan:        accessTokenLifeSpan,
		requesterIssuedCredentials: requesterIssuedCredentials,
	}
}

// BearerTokenMaxValidity is the number of seconds that a bearer token is valid
const BearerTokenMaxValidity = 5

// Configure the service
func (s *authzServer) Configure(clockSkewInMilliseconds int, secureMode bool) error {
	s.clockSkew = time.Duration(clockSkewInMilliseconds) * time.Millisecond
	s.secureMode = secureMode
	if secureMode && s.accessTokenLifeSpan != secureAccessTokenLifeSpan {
		log.Logger().Warnf("Access Token life span changed to %s in strictmode", secureAccessTokenLifeSpan)
		s.accessTokenLifeSpan = secureAccessTokenLifeSpan
	}
	return nil
}

// CreateAccessToken extracts the claims out of the request, checks the validity and builds the access token
func (s *authzServer) CreateAccessToken(ctx context.Context, request services.CreateAccessTokenRequest) (*services.AccessTokenResult, *ErrorResponse) {
	var oauthError *ErrorResponse
	var result *services.AccessTokenResult

	validationCtx, err := s.validateAccessTokenRequest(ctx, request.RawJwtBearerToken)
	if err != nil {
		oauthError = &ErrorResponse{Code: "invalid_request", Description: err}
	} else {
		var accessToken string
		var rawToken services.NutsAccessToken
		accessToken, rawToken, err = s.buildAccessToken(ctx, *validationCtx.requester, *validationCtx.authorizer, validationCtx.purposeOfUse, validationCtx.contractVerificationResult, validationCtx.credentialIDs)
		if err == nil {
			result = &services.AccessTokenResult{
				AccessToken: accessToken,
				ExpiresIn:   int(rawToken.Expiration - rawToken.IssuedAt),
			}
		} else {
			oauthError = &ErrorResponse{Code: "server_error"}
			if !s.secureMode {
				// Only set details when secure mode is disabled
				oauthError.Description = err
			}
		}
	}

	if err != nil {
		var requesterDID, authorizerDID string
		if validationCtx.jwtBearerToken != nil {
			requesterDID = validationCtx.jwtBearerToken.Issuer()
			authorizerDID = validationCtx.jwtBearerToken.Subject()
		}
		log.Logger().
			WithField(core.LogFieldRequesterDID, requesterDID).
			WithField(core.LogFieldAuthorizerDID, authorizerDID).
			WithError(err).
			Warn("Unable to create access token, probably due to JWT grant token validation")
	}

	if oauthError == nil {
		return result, nil
	}
	return nil, oauthError
}

func (s *authzServer) validateAccessTokenRequest(ctx context.Context, bearerToken string) (*validationContext, error) {
	validationCtx := &validationContext{rawJwtBearerToken: bearerToken}

	// extract the JwtBearerToken, validates according to RFC003 §5.2.1.1
	// also check if used algorithms are according to spec (ES*** and PS***)
	// and checks basic validity. Set jwtBearerTokenClaims in validationContext
	if err := s.parseAndValidateJwtBearerToken(validationCtx); err != nil {
		return validationCtx, fmt.Errorf("jwt bearer token validation failed: %w", err)
	}

	// check the maximum validity, according to RFC003 §5.2.1.4
	if validationCtx.jwtBearerToken.Expiration().Sub(validationCtx.jwtBearerToken.IssuedAt()).Seconds() > BearerTokenMaxValidity {
		return validationCtx, errors.New("JWT validity too long")
	}

	// check the requester against the registry, according to RFC003 §5.2.1.3
	// checks signing certificate and sets vendor, requesterName in validationContext
	if err := s.validateIssuer(validationCtx); err != nil {
		return validationCtx, err
	}

	// check if the authorizer is registered by this vendor, according to RFC003 §5.2.1.8
	if err := s.validateSubject(ctx, validationCtx); err != nil {
		return validationCtx, err
	}

	// Validate the AuthTokenContainer, according to RFC003 §5.2.1.5
	usi, err := validationCtx.userIdentity()
	if err != nil {
		return validationCtx, err
	}
	if usi != nil {
		if validationCtx.contractVerificationResult, err = s.contractNotary.VerifyVP(*usi, nil); err != nil {
			return validationCtx, fmt.Errorf("identity verification failed: %w", err)
		}

		if validationCtx.contractVerificationResult.Validity() != contract.Valid {
			return validationCtx, fmt.Errorf("identity validation failed: %s", validationCtx.contractVerificationResult.Reason())
		}

		// checks if the name from the login contract matches with the registered name of the issuer.
		if err := s.validateRequester(validationCtx); err != nil {
			return validationCtx, err
		}
	}

	// validate the endpoint in aud, according to RFC003 §5.2.1.9
	if err := s.validatePurposeOfUse(validationCtx); err != nil {
		return validationCtx, err
	}

	// validate the endpoint in aud, according to RFC003 §5.2.1.6
	if err := s.validateAudience(validationCtx); err != nil {
		return validationCtx, err
	}

	// validate the legal base, according to RFC003 §5.2.1.7
	if err = s.validateAuthorizationCredentials(validationCtx); err != nil {
		return validationCtx, err
	}

	return validationCtx, nil
}

// checks if the name from the login contract matches with the registered name of the issuer.
func (s *authzServer) validateRequester(context *validationContext) error {
	actualName := context.contractVerificationResult.ContractAttribute(contract.LegalEntityAttr)
	actualCity := context.contractVerificationResult.ContractAttribute(contract.LegalEntityCityAttr)
	found := false
	for _, identity := range context.requesterOrganizationIdentities {
		if actualName == identity.name && actualCity == identity.city {
			found = true
			break
		}
	}
	if !found {
		log.Logger().Warn("Token request validation failed, requester does not have any credential that match the organization name and city in the contract.")
		return errors.New("legal entity mismatch")
	}
	return nil
}

// check if the purposeOfUse is filled and adds it to the validationContext
func (s *authzServer) validatePurposeOfUse(context *validationContext) error {
	purposeOfUse := context.stringVal(purposeOfUseClaim)
	if purposeOfUse == nil {
		purposeOfUse = context.stringVal(purposeOfUseClaimDeprecated)
		if purposeOfUse == nil {
			return errors.New("no purposeOfUse given")
		}
	}

	context.purposeOfUse = *purposeOfUse

	return nil
}

// check if the aud service identifier matches the oauth endpoint of the requested service
func (s *authzServer) validateAudience(context *validationContext) error {
	if len(context.jwtBearerToken.Audience()) != 1 {
		return errors.New("aud does not contain a single URI")
	}

	// parsing is already done in a previous check
	subject, _ := did.ParseDID(context.jwtBearerToken.Subject())

	endpointURL, err := s.serviceResolver.GetCompoundServiceEndpoint(*subject, context.purposeOfUse, services.OAuthEndpointType, true)
	if err != nil {
		return err
	}
	if context.jwtBearerToken.Audience()[0] != endpointURL {
		return errors.New("aud does not contain correct endpoint URL")
	}
	return nil
}

// check the requester against the registry, according to RFC003 §5.2.1.3
// - the signing key (KID) must be present as assertionMethod in the issuer's DID.
// - the requester name/city which must match the login contract.
func (s *authzServer) validateIssuer(vContext *validationContext) error {
	if requester, err := did.ParseDID(vContext.jwtBearerToken.Issuer()); err != nil {
		return fmt.Errorf(errInvalidIssuerFmt, err)
	} else {
		vContext.requester = requester
	}

	// See RFC003 §5.2.1.3.
	kidDID, err := didservice.GetDIDFromURL(vContext.kid)
	if err != nil {
		return fmt.Errorf(errInvalidIssuerKeyFmt, err)
	}
	if !kidDID.Equals(*vContext.requester) {
		return fmt.Errorf("jwt bearer token issuer (%s) does not match signing key DID (%s)", vContext.requester, kidDID)
	}

	validationTime := vContext.jwtBearerToken.IssuedAt()
	if _, err := s.keyResolver.ResolveSigningKey(vContext.kid, &validationTime); err != nil {
		return fmt.Errorf(errInvalidIssuerKeyFmt, err)
	}

	searchTerms := []vcr.SearchTerm{
		{IRIPath: jsonld.CredentialSubjectPath, Value: vContext.jwtBearerToken.Issuer()},
		{IRIPath: jsonld.OrganizationNamePath, Type: vcr.NotNil},
		{IRIPath: jsonld.OrganizationCityPath, Type: vcr.NotNil},
	}
	vcs, err := s.vcFinder.Search(context.Background(), searchTerms, false, &validationTime)
	if err != nil {
		return fmt.Errorf(errInvalidIssuerFmt, err)
	}

	if len(vcs) == 0 {
		return errors.New("requester has no trusted organization VC")
	}

	reader := jsonld.Reader{
		DocumentLoader:           s.jsonldManager.DocumentLoader(),
		AllowUndefinedProperties: true,
	}
	for _, vc := range vcs {
		document, err := reader.Read(vc)
		if err != nil {
			return fmt.Errorf("could not expand credential to JSON-LD: %w", err)
		}
		orgNames := document.ValueAt(jsonld.OrganizationNamePath)
		orgCities := document.ValueAt(jsonld.OrganizationCityPath)
		vContext.requesterOrganizationIdentities = append(vContext.requesterOrganizationIdentities, organizationIdentity{
			// must exist because we queried it that way
			name: orgNames[0].String(),
			city: orgCities[0].String(),
		})
	}

	return nil
}

// check if the authorizer is registered by this vendor, according to RFC003 §5.2.1.8
func (s *authzServer) validateSubject(ctx context.Context, validationCtx *validationContext) error {
	if validationCtx.jwtBearerToken.Subject() == "" {
		return fmt.Errorf(errInvalidSubjectFmt, errors.New("missing"))
	}

	subject, err := did.ParseDID(validationCtx.jwtBearerToken.Subject())
	if err != nil {
		return fmt.Errorf(errInvalidSubjectFmt, err)
	}
	validationCtx.authorizer = subject

	iat := validationCtx.jwtBearerToken.IssuedAt()
	signingKeyID, err := s.keyResolver.ResolveSigningKeyID(*subject, &iat)
	if err != nil {
		return err
	}
	if !s.privateKeyStore.Exists(ctx, signingKeyID) {
		return fmt.Errorf("subject.vendor: %s is not managed by this node", subject)
	}

	return nil
}

// validate the credentials in the vcs claim according to §5.2.1.7.
// Every credential must be valid (including its signature), have an ID that starts with the DID of its issuer,
// and have the requester (jwt.iss) as credentialSubject.
// NutsAuthorizationCredentials must also be issued by the authorizer (jwt.sub).
// Credentials of a type in requesterIssuedCredentials may also be issued by the requester with the authorizer as credentialSubject.
// Only the IDs of the credentials end up in the access token.
func (s *authzServer) validateAuthorizationCredentials(context *validationContext) error {
	vcs, err := context.verifiableCredentials()
	if err != nil {
		return fmt.Errorf(errInvalidVCClaim, err)
	}

	for _, cred := range vcs {
		if cred.ID == nil {
			return fmt.Errorf(errInvalidVCClaim, errors.New("credential without ID"))
		}
	}

	// no creds, return
	if len(vcs) == 0 {
		return nil
	}

	iat := context.jwtBearerToken.IssuedAt()
	iss := context.jwtBearerToken.Issuer()
	sub := context.jwtBearerToken.Subject()

	for _, cred := range vcs {
		// first check if the VC is valid and if the signature is correct
		if err := s.vcVerifier.Verify(cred, true, true, &iat); err != nil {
			return fmt.Errorf(errInvalidVCClaim, err)
		}
		// The credential ID must start with the DID of its issuer.
		// Otherwise, a credential could carry the ID of a credential of another issuer.
		if err := validateCredentialID(cred); err != nil {
			return fmt.Errorf(errInvalidVCClaim, err)
		}

		if cred.IsType(*credential.NutsAuthorizationCredentialTypeURI) {
			// The credential issuer equals the sub field of the JWT.
			if cred.Issuer.String() != sub {
				return fmt.Errorf("issuer %s of authorization credential with ID: %s does not match jwt.sub: %s", cred.Issuer.String(), cred.ID.String(), sub)
			}

			// The credential credentialSubject.id equals the iss field of the JWT.
			subjectID, err := credentialSubjectID(cred)
			if err != nil {
				return fmt.Errorf(errInvalidVCClaim, err)
			}
			if subjectID != iss {
				return fmt.Errorf("credentialSubject.ID %s of authorization credential with ID: %s does not match jwt.iss: %s", subjectID, cred.ID.String(), iss)
			}
			continue
		}

		// Any other credential must be about the requester: its credentialSubject.id equals the iss field of the JWT.
		// The exception is a credential of a configured type that the requester issued to the authorizer.
		subjectID, err := credentialSubjectID(cred)
		if err != nil {
			return fmt.Errorf(errInvalidVCClaim, err)
		}
		if subjectID != iss && !(subjectID == sub && cred.Issuer.String() == iss && s.isRequesterIssuedType(cred)) {
			return fmt.Errorf(errInvalidVCClaim, fmt.Errorf("credentialSubject.ID %s of credential with ID: %s does not match jwt.iss: %s", subjectID, cred.ID.String(), iss))
		}
	}

	// all credentials are validated, add their IDs to the validationContext
	context.credentialIDs = make([]string, len(vcs))
	for i, cred := range vcs {
		context.credentialIDs[i] = cred.ID.String()
	}

	return nil
}

// isRequesterIssuedType returns true when the credential has exactly one type besides VerifiableCredential,
// and that type is listed in requesterIssuedCredentials.
func (s *authzServer) isRequesterIssuedType(cred vc2.VerifiableCredential) bool {
	specificTypes := credential.ExtractTypes(cred)
	return len(specificTypes) == 1 && slices.Contains(s.requesterIssuedCredentials, specificTypes[0])
}

// validateCredentialID checks that the ID of the credential starts with the DID of its issuer.
func validateCredentialID(cred vc2.VerifiableCredential) error {
	idDID, err := didservice.GetDIDFromURL(cred.ID.String())
	if err != nil || idDID.String() != cred.Issuer.String() {
		return fmt.Errorf("ID of credential with ID: %s must start with its issuer: %s", cred.ID.String(), cred.Issuer.String())
	}
	return nil
}

// credentialSubjectID returns the ID of the single credentialSubject of the given credential.
func credentialSubjectID(cred vc2.VerifiableCredential) (string, error) {
	if len(cred.CredentialSubject) != 1 {
		return "", fmt.Errorf("credential with ID: %s must have exactly one credentialSubject", cred.ID.String())
	}
	var subjects []struct {
		ID string `json:"id"`
	}
	if err := cred.UnmarshalCredentialSubject(&subjects); err != nil {
		return "", fmt.Errorf("credential with ID: %s: %w", cred.ID.String(), err)
	}
	if len(subjects) != 1 || subjects[0].ID == "" {
		return "", fmt.Errorf("credential with ID: %s: unable to get subject DID from VC: credentialSubject without ID", cred.ID.String())
	}
	return subjects[0].ID, nil
}

// parseAndValidateJwtBearerToken validates the jwt signature and returns the containing claims
func (s *authzServer) parseAndValidateJwtBearerToken(context *validationContext) error {
	var kidHdr string
	token, err := nutsCrypto.ParseJWT(context.rawJwtBearerToken, func(kid string) (crypto.PublicKey, error) {
		kidHdr = kid
		return s.keyResolver.ResolveSigningKey(kid, nil)
	}, jwt.WithAcceptableSkew(s.clockSkew))
	if err != nil {
		return err
	}

	// this should be ok since it has already succeeded before
	context.jwtBearerToken = token
	context.kid = kidHdr
	return nil
}

// IntrospectAccessToken fills the fields in NutsAccessToken from the given Jwt Access Token
func (s *authzServer) IntrospectAccessToken(ctx context.Context, accessToken string) (*services.NutsAccessToken, error) {
	// Validate typ header before full parsing to reject non-access-token JWTs early
	msg, err := jws.ParseString(accessToken)
	if err != nil {
		return nil, fmt.Errorf("invalid access token headers: %w", err)
	}
	if len(msg.Signatures()) != 1 {
		return nil, errors.New("invalid access token: expected exactly one signature")
	}
	hdrs := msg.Signatures()[0].ProtectedHeaders()
	if typ := hdrs.Type(); typ != "at+jwt" {
		return nil, fmt.Errorf("invalid access token typ header (expected 'at+jwt', got '%s')", typ)
	}
	kidHdr := hdrs.KeyID()

	token, err := nutsCrypto.ParseJWT(accessToken, func(kid string) (crypto.PublicKey, error) {
		if !s.privateKeyStore.Exists(ctx, kid) {
			return nil, fmt.Errorf("could not check if JWT signing key exists (kid=%s)", kid)
		}
		return s.keyResolver.ResolveSigningKey(kid, nil)
	}, jwt.WithAcceptableSkew(s.clockSkew))
	if err != nil {
		return nil, err
	}

	result := &services.NutsAccessToken{}

	if err := result.FromMap(token.PrivateClaims()); err != nil {
		return nil, err
	}

	result.Subject = token.Subject()
	result.Issuer = token.Issuer()
	result.IssuedAt = token.IssuedAt().Unix()
	result.Expiration = token.Expiration().Unix()

	// Validate required claims
	if result.Issuer == "" {
		return nil, errors.New("missing required 'iss' claim in access token")
	}
	if result.Subject == "" {
		return nil, errors.New("missing required 'sub' claim in access token")
	}
	if result.Service == "" {
		return nil, errors.New("missing required 'service' claim in access token")
	}

	// Validate issuer-to-kid binding: the DID in the kid header must match the iss claim
	kidDID, err := didservice.GetDIDFromURL(kidHdr)
	if err != nil {
		return nil, fmt.Errorf("invalid kid header in access token: %w", err)
	}
	if kidDID.String() != result.Issuer {
		return nil, fmt.Errorf("access token issuer (%s) does not match signing key DID (%s)", result.Issuer, kidDID.String())
	}

	return result, nil
}

// todo split this func for easier testing
// BuildAccessToken builds an access token based on the oauth claims and the identity of the user provided by the identityValidationResult
// The token gets signed with the authorizers private key and returned as a string.
// it also returns the claims in the form of a services.NutsAccessToken
// It performs no additional validation, it just uses the values in the given validationContext
func (s *authzServer) buildAccessToken(ctx context.Context, requester did.DID, authorizer did.DID, purposeOfUse string, userIdentity contract.VPVerificationResult, credentialIDs []string) (string, services.NutsAccessToken, error) {
	accessToken := services.NutsAccessToken{}
	issueTime := time.Now()

	accessToken.Service = purposeOfUse
	accessToken.Expiration = time.Now().Add(s.accessTokenLifeSpan).UTC().Unix()
	accessToken.IssuedAt = issueTime.UTC().Unix()
	accessToken.Issuer = authorizer.String()
	accessToken.Subject = requester.String()

	if userIdentity != nil {
		disclosedAttributeFn := userIdentity.DisclosedAttribute

		// based on https://openid.net/specs/openid-connect-basic-1_0.html#StandardClaims
		accessToken.Initials = toStrPtr(disclosedAttributeFn(services.InitialsTokenClaim))
		accessToken.FamilyName = toStrPtr(disclosedAttributeFn(services.FamilyNameTokenClaim))
		accessToken.Prefix = toStrPtr(disclosedAttributeFn(services.PrefixTokenClaim))
		accessToken.Email = toStrPtr(disclosedAttributeFn(services.EmailTokenClaim))
		accessToken.AssuranceLevel = toStrPtr(disclosedAttributeFn(services.AssuranceLevelClaim))
		accessToken.UserRole = toStrPtr(disclosedAttributeFn(services.UserRoleClaim))
		accessToken.Username = toStrPtr(disclosedAttributeFn(services.UsernameClaim))
	}

	if len(credentialIDs) > 0 {
		accessToken.Credentials = credentialIDs
	}

	var keyVals map[string]interface{}

	data, _ := json.Marshal(accessToken)

	if err := json.Unmarshal(data, &keyVals); err != nil {
		return "", accessToken, err
	}

	// Sign with the private key of the issuer
	signingKeyID, err := s.keyResolver.ResolveSigningKeyID(authorizer, &issueTime)
	if err != nil {
		return "", accessToken, err
	}
	token, err := s.privateKeyStore.SignJWT(ctx, keyVals, map[string]interface{}{"typ": "at+jwt"}, signingKeyID)
	if err != nil {
		return token, accessToken, fmt.Errorf("could not build accessToken: %w", err)
	}

	return token, accessToken, err
}

func toStrPtr(value string) *string {
	return &value
}
