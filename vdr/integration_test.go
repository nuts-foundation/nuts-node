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

package vdr

import (
	"context"
	"fmt"
	"github.com/nuts-foundation/nuts-node/v5/audit"
	"github.com/nuts-foundation/nuts-node/v5/pki"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/nuts-node/v5/core"
	"github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/events"
	"github.com/nuts-foundation/nuts-node/v5/network"
	"github.com/nuts-foundation/nuts-node/v5/storage"
	"github.com/nuts-foundation/nuts-node/v5/test"
	"github.com/nuts-foundation/nuts-node/v5/test/io"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didservice"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/nuts-foundation/nuts-node/v5/vdr/types"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test the full stack by testing creating and updating DID documents.
func TestVDRIntegration_Test(t *testing.T) {
	ctx := setup(t)

	// Start with a first and fresh document named DocumentA.
	docA, _, err := ctx.vdr.Create(ctx.audit, didservice.DefaultCreationOptions())
	require.NoError(t, err)
	assert.NotNil(t, docA)

	docAID := docA.ID

	// Check if the document can be found in the store
	docA, metadataDocA, err := ctx.docResolver.Resolve(docA.ID, nil)
	require.NoError(t, err)

	assert.NotNil(t, docA)
	assert.NotNil(t, metadataDocA)
	assert.Equal(t, docAID, docA.ID)

	// Try to update the document with a service
	serviceID, _ := url.Parse(docA.ID.String() + "#service-1")
	newService := did.Service{
		ID:              ssi.URI{URL: *serviceID},
		Type:            "service",
		ServiceEndpoint: []interface{}{"http://example.com/service"},
	}

	docA.Service = append(docA.Service, newService)

	err = ctx.vdr.Update(ctx.audit, docAID, *docA)
	require.NoError(t, err, "unable to update docA with a new service")

	// Resolve the document and check it contents
	docA, metadataDocA, err = ctx.docResolver.Resolve(docA.ID, nil)
	require.NoError(t, err, "unable to resolve updated document")
	assert.Len(t, docA.Service, 1)
	assert.Equal(t, newService, docA.Service[0],
		"expected updated docA to have a service")

	// Create a new DID Document we name DocumentB
	docB, _, err := ctx.vdr.Create(ctx.audit, didservice.DefaultCreationOptions())
	require.NoError(t, err, "unexpected error while creating DocumentB")
	assert.NotNil(t, docB,
		"a new document should have been created")
	_, _, err = ctx.docResolver.Resolve(docB.ID, nil)
	assert.NoError(t, err,
		"unexpected error while resolving documentB")

	// Update the controller of DocumentA with DocumentB
	// And remove it's own authenticationMethod
	docA.Controller = []did.DID{docB.ID}
	docA.AssertionMethod = []did.VerificationRelationship{}
	docA.CapabilityInvocation = []did.VerificationRelationship{}
	docA.VerificationMethod = []*did.VerificationMethod{}
	docA.KeyAgreement = []did.VerificationRelationship{}
	err = ctx.vdr.Update(ctx.audit, docAID, *docA)
	require.NoError(t, err, "unable to update documentA with a new controller")

	// Resolve and check DocumentA
	docA, metadataDocA, err = ctx.docResolver.Resolve(docA.ID, nil)
	require.NoError(t, err, "unable to resolve updated documentA")
	assert.Equal(t, []did.DID{docB.ID}, docA.Controller,
		"expected updated documentA to have documentB as its controller")

	assert.Empty(t, docA.CapabilityInvocation,
		"expected documentA to have no CapabilityInvocation")

	// Update and check DocumentA with a new service:
	serviceID, _ = url.Parse(docA.ID.String() + "#service-2")
	newService = did.Service{
		ID:              ssi.URI{URL: *serviceID},
		Type:            "service-2",
		ServiceEndpoint: []interface{}{"http://example.com/service2"},
	}
	docA.Service = append(docA.Service, newService)

	err = ctx.vdr.Update(ctx.audit, docA.ID, *docA)
	require.NoError(t, err, "unable to update documentA with a new service")
	// Resolve and check if the service has been added
	docA, metadataDocA, err = ctx.docResolver.Resolve(docA.ID, nil)
	require.NoError(t, err, "unable to resolve updated documentA")
	require.Len(t, docA.Service, 2, "expected documentA to have 2 services after the update")
	assert.Equal(t, newService, docA.Service[1],
		"news service of document a does not contain expected values")

	// deactivate document B
	docUpdater := &didservice.Manipulator{KeyCreator: ctx.cryptoInstance, Updater: ctx.vdr, Resolver: ctx.docResolver}
	err = docUpdater.Deactivate(ctx.audit, docB.ID)
	assert.NoError(t, err,
		"expected deactivation to succeed")

	docB, _, err = ctx.docResolver.Resolve(docB.ID, &types.ResolveMetadata{AllowDeactivated: true})
	assert.NoError(t, err)
	assert.Len(t, docB.CapabilityInvocation, 0,
		"expected document B to not have any CapabilityInvocation methods after deactivation")

	// try to deactivate the document again
	err = docUpdater.Deactivate(ctx.audit, docB.ID)
	assert.ErrorIs(t, err, types.ErrDeactivated,
		"expected an error when trying to deactivate an already deactivated document")

	// try to update document A should fail since it no longer has an active controller
	docA.Service = docA.Service[1:]
	err = ctx.vdr.Update(ctx.audit, docAID, *docA)
	assert.EqualError(t, err, "update DID document: could not find any controllers for document")
}

func TestVDRIntegration_ConcurrencyTest(t *testing.T) {
	ctx := setup(t)

	// Start with a first and fresh document named DocumentA.
	initialDoc, _, err := ctx.vdr.Create(ctx.audit, didservice.DefaultCreationOptions())
	require.NoError(t, err)
	assert.NotNil(t, initialDoc)

	// Check if the document can be found in the store
	initialDoc, _, err = ctx.docResolver.Resolve(initialDoc.ID, nil)
	require.NoError(t, err)

	const procs = 10
	wg := sync.WaitGroup{}
	wg.Add(procs)
	currDoc, _, _ := ctx.docResolver.Resolve(initialDoc.ID, nil)
	for i := 0; i < procs; i++ {
		go func(num int) {
			newDoc := *currDoc
			serviceID, _ := url.Parse(fmt.Sprintf("%s#service-%d", currDoc.ID, num))
			newService := did.Service{
				ID:              ssi.URI{URL: *serviceID},
				Type:            fmt.Sprintf("service-%d", num),
				ServiceEndpoint: []interface{}{"http://example.com/service"},
			}

			newDoc.Service = append(currDoc.Service, newService)
			err := ctx.vdr.Update(ctx.audit, currDoc.ID, newDoc)
			assert.NoError(t, err, "unable to update doc with a new service")
			wg.Done()
		}(i)
	}
	wg.Wait()
}

func TestVDRIntegration_ReprocessEvents(t *testing.T) {
	ctx := setup(t)

	// Create a DID document, which adds its transaction to the DAG and the document to the DID store.
	// The network notifies the VDR before Create returns, so no more documents are added after it.
	_, _, err := ctx.vdr.Create(audit.TestContext(), didservice.DefaultCreationOptions())
	require.NoError(t, err)
	addedBefore := ctx.documentsAdded.Load()

	_, err = ctx.network.Reprocess(context.Background(), didDocumentType)
	require.NoError(t, err)

	test.WaitFor(t, func() (bool, error) {
		return ctx.documentsAdded.Load() > addedBefore, nil
	}, 5*time.Second, "timeout while waiting for the DID document to be reprocessed")
}

// countingStore counts the DID documents that are added to the DID store.
type countingStore struct {
	didstore.Store
	added *atomic.Int32
}

func (s countingStore) Add(document did.Document, transaction didstore.Transaction) error {
	defer s.added.Add(1)
	return s.Store.Add(document, transaction)
}

type testContext struct {
	network        network.Transactions
	documentsAdded *atomic.Int32
	vdr            *VDR
	eventPublisher events.Event
	docCreator     didservice.Creator
	docResolver    didservice.Resolver
	cryptoInstance *crypto.Crypto
	audit          context.Context
}

func setup(t *testing.T) testContext {
	// === Setup ===
	testDir := io.TestDirectory(t)
	nutsConfig := *core.NewServerConfig()
	nutsConfig.Verbosity = "debug"
	nutsConfig.Datadir = testDir

	// Configure the logger:
	var lvl log.Level
	var err error
	// initialize logger, verbosity flag needs to be available
	if lvl, err = log.ParseLevel(nutsConfig.Verbosity); err != nil {
		t.Fatal(err)
	}
	log.SetLevel(lvl)
	log.SetFormatter(&log.TextFormatter{ForceColors: true})

	// Startup crypto
	cryptoInstance := crypto.NewCryptoInstance()
	cryptoInstance.Configure(nutsConfig)

	// Storage
	storageProvider := storage.StaticKVStoreProvider{
		Store: storage.CreateTestBBoltStore(t, testDir+"/test.db"),
	}

	// DID Store
	documentsAdded := new(atomic.Int32)
	didStore := countingStore{Store: didstore.NewTestStore(t), added: documentsAdded}
	docResolver := didservice.Resolver{Store: didStore}
	docCreator := didservice.Creator{KeyStore: cryptoInstance}

	// Startup events
	eventPublisher := events.NewTestManager(t)

	// Create PKI engine
	pkiValidator := pki.New()
	pkiValidator.Configure(nutsConfig)
	// is not pkiValidator.Start()-ed

	// Startup the network layer
	networkCfg := network.DefaultConfig()
	networkCfg.GrpcAddr = "localhost:5555"
	nutsNetwork := network.NewNetworkInstance(
		networkCfg,
		didStore,
		cryptoInstance,
		eventPublisher,
		&storageProvider,
		pkiValidator,
	)
	nutsNetwork.Configure(nutsConfig)
	nutsNetwork.Start()
	t.Cleanup(func() {
		nutsNetwork.Shutdown()
	})

	// Init the VDR
	vdr := NewVDR(DefaultConfig(), cryptoInstance, nutsNetwork, didStore, eventPublisher)
	vdr.Configure(nutsConfig)
	err = vdr.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		vdr.Shutdown()
	})

	return testContext{
		network:        nutsNetwork,
		documentsAdded: documentsAdded,
		vdr:            vdr,
		eventPublisher: eventPublisher,
		docCreator:     docCreator,
		docResolver:    docResolver,
		cryptoInstance: cryptoInstance,
		audit:          audit.TestContext(),
	}
}
