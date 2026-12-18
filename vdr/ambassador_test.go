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
	crypto2 "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nuts-foundation/nuts-node/v5/audit"
	"github.com/nuts-foundation/nuts-node/v5/network"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/jwk"
	"github.com/nats-io/nats.go"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/nuts-node/v5/crypto"
	"github.com/nuts-foundation/nuts-node/v5/crypto/hash"
	"github.com/nuts-foundation/nuts-node/v5/events"
	"github.com/nuts-foundation/nuts-node/v5/network/dag"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didservice"
	"github.com/nuts-foundation/nuts-node/v5/vdr/didstore"
	"github.com/nuts-foundation/nuts-node/v5/vdr/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// mockKeyCreator creates a single new key
type mockKeyCreator struct {
	key crypto.Key
}

// New creates a new valid key with the correct KID
func (m *mockKeyCreator) New(_ context.Context, fn crypto.KIDNamingFunc) (crypto.Key, error) {
	if m.key == nil {
		privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		kid, _ := fn(privateKey.Public())

		m.key = &crypto.TestKey{
			PrivateKey: privateKey,
			Kid:        kid,
		}
	}
	return m.key, nil
}

type testTransaction struct {
	clock        uint32
	signingKey   jwk.Key
	signingKeyID string
	signingTime  time.Time
	ref          hash.SHA256Hash
	payloadHash  hash.SHA256Hash
	payloadType  string
	prevs        []hash.SHA256Hash
	pal          [][]byte
	data         []byte
}

func (s testTransaction) SigningKey() jwk.Key {
	return s.signingKey
}

func (s testTransaction) SigningKeyID() string {
	return s.signingKeyID
}

func (s testTransaction) SigningTime() time.Time {
	return s.signingTime
}

func (s testTransaction) Ref() hash.SHA256Hash {
	return s.ref
}

func (s testTransaction) PAL() [][]byte {
	return s.pal
}

func (s testTransaction) PayloadHash() hash.SHA256Hash {
	return s.payloadHash
}

func (s testTransaction) PayloadType() string {
	return s.payloadType
}
func (s testTransaction) SigningAlgorithm() string {
	panic("implement me")
}

func (s testTransaction) Previous() []hash.SHA256Hash {
	return s.prevs
}

func (s testTransaction) Version() dag.Version {
	panic("implement me")
}

func (s testTransaction) MarshalJSON() ([]byte, error) {
	panic("implement me")
}

func (s testTransaction) Data() []byte {
	return s.data
}

func (s testTransaction) Clock() uint32 {
	return s.clock
}

const signingKeyID = "did:nuts:123#validKeyID123"

func TestAmbassador_Start(t *testing.T) {
	t.Run("error on network subscription", func(t *testing.T) {
		ctx := newMockContext(t)
		ctx.network.EXPECT().WithPersistency()
		ctx.network.EXPECT().Subscribe("vdr", gomock.Any(), gomock.Any(), gomock.Any()).Return(errors.New("error"))

		err := ctx.ambassador.Start()

		assert.EqualError(t, err, "error")
	})

	t.Run("error on stream subscription", func(t *testing.T) {
		ctx := newMockContext(t)
		ctx.network.EXPECT().WithPersistency()
		ctx.network.EXPECT().Subscribe("vdr", gomock.Any(), gomock.Any(), gomock.Any())
		mockPool := events.NewMockConnectionPool(ctx.ctrl)
		mockConnection := events.NewMockConn(ctx.ctrl)
		ctx.eventManager.EXPECT().Pool().Return(mockPool)
		mockPool.EXPECT().Acquire(gomock.Any()).Return(mockConnection, nil, nil)
		mockConnection.EXPECT().JetStream().Return(nil, errors.New("b00m!"))

		err := ctx.ambassador.Start()

		assert.EqualError(t, err, "failed to subscribe to REPROCESS event stream: b00m!")
	})

	t.Run("error on nats connection acquire", func(t *testing.T) {
		ctx := newMockContext(t)
		ctx.network.EXPECT().WithPersistency()
		ctx.network.EXPECT().Subscribe("vdr", gomock.Any(), gomock.Any(), gomock.Any())
		mockPool := events.NewMockConnectionPool(ctx.ctrl)
		ctx.eventManager.EXPECT().Pool().Return(mockPool)
		mockPool.EXPECT().Acquire(gomock.Any()).Return(nil, nil, errors.New("b00m!"))

		err := ctx.ambassador.Start()

		assert.EqualError(t, err, "failed to subscribe to REPROCESS event stream: b00m!")
	})
}

func TestAmbassador_handleReprocessEvent(t *testing.T) {
	// going any deeper with unit tests is useless since Nats does not contain any interfaces, just types
	t.Run("ack fails", func(t *testing.T) {
		ctx := newMockContext(t)
		twp := events.TransactionWithPayload{
			Transaction: testTransaction{},
			Payload:     []byte("payload"),
		}
		twpJson, _ := json.Marshal(twp)

		ctx.ambassador.handleReprocessEvent(&nats.Msg{Data: twpJson})
	})

	// publishReprocessEvent starts the ambassador on a real event manager and publishes the given event on the
	// REPROCESS subject of DID documents, the way anything connected to the event stream can.
	publishReprocessEvent := func(t *testing.T, ctx mockContext, twp events.TransactionWithPayload) {
		ctx.ambassador.eventManager = events.NewTestManager(t)
		ctx.network.EXPECT().WithPersistency()
		ctx.network.EXPECT().Subscribe("vdr", gomock.Any(), gomock.Any(), gomock.Any())
		require.NoError(t, ctx.ambassador.Start())

		data, err := json.Marshal(twp)
		require.NoError(t, err)
		// the connection is shared with the ambassador's subscription and closed when the event manager shuts down
		_, js, err := ctx.ambassador.eventManager.Pool().Acquire(context.Background())
		require.NoError(t, err)
		_, err = js.Publish(events.ReprocessStream+"."+didDocumentType, data)
		require.NoError(t, err)
	}

	t.Run("transaction is read from the local DAG, not from the event", func(t *testing.T) {
		ctx := newMockContext(t)
		eventTX := dag.CreateTestTransactionWithJWK(1)
		didDocument, signingKey, err := newDidDoc()
		require.NoError(t, err)
		didDocumentBytes, _ := json.Marshal(didDocument)
		localTX := testTransaction{
			signingKey:  signingKey,
			signingTime: time.Now(),
			ref:         eventTX.Ref(),
			payloadHash: hash.SHA256Sum(didDocumentBytes),
			payloadType: didDocumentType,
		}
		stored := make(chan struct{})
		ctx.network.EXPECT().GetTransaction(eventTX.Ref()).Return(localTX, nil)
		ctx.network.EXPECT().GetTransactionPayload(eventTX.Ref()).Return(didDocumentBytes, nil)
		ctx.didStore.EXPECT().Add(gomock.Any(), toStoreTX(localTX)).DoAndReturn(func(document did.Document, _ didstore.Transaction) error {
			assert.Equal(t, didDocument.ID, document.ID)
			return nil
		})
		// DiscoverServices is the last call of the handler, so the test only continues when the handler is done
		ctx.network.EXPECT().DiscoverServices(didDocument.ID).Do(func(_ did.DID) {
			close(stored)
		})

		publishReprocessEvent(t, ctx, events.TransactionWithPayload{Transaction: eventTX, Payload: []byte("payload from the event")})

		select {
		case <-stored:
		case <-time.After(5 * time.Second):
			t.Fatal("DID document from the local DAG was not stored")
		}
	})
	t.Run("transaction that is not in the local DAG is ignored", func(t *testing.T) {
		ctx := newMockContext(t)
		eventTX := dag.CreateTestTransactionWithJWK(1)
		didDocument, _, err := newDidDoc()
		require.NoError(t, err)
		didDocumentBytes, _ := json.Marshal(didDocument)
		lookedUp := make(chan struct{})
		ctx.network.EXPECT().GetTransaction(eventTX.Ref()).DoAndReturn(func(_ hash.SHA256Hash) (dag.Transaction, error) {
			close(lookedUp)
			return nil, dag.ErrTransactionNotFound
		})

		publishReprocessEvent(t, ctx, events.TransactionWithPayload{Transaction: eventTX, Payload: didDocumentBytes})

		select {
		case <-lookedUp:
		case <-time.After(5 * time.Second):
			t.Fatal("transaction from the event was not looked up in the local DAG")
		}
	})
}

func TestAmbassador_handleNetworkEvent(t *testing.T) {
	t.Run("nok - incorrect payloadType", func(t *testing.T) {
		tx := testTransaction{
			signingKeyID: signingKeyID,
			signingTime:  time.Unix(1628000000, 0),
			ref:          hash.SHA256Sum([]byte("ref")),
			payloadHash:  hash.SHA256Sum([]byte("payload")),
			payloadType:  didDocumentType,
		}
		tx.payloadType = ""
		am := ambassador{}
		value, err := am.handleNetworkEvent(dag.Event{Transaction: tx})
		assert.False(t, value)
		assert.True(t, errors.As(err, new(dag.EventFatal)))
		assert.EqualError(t, err, "could not process new DID Document: wrong payload type for this subscriber. Can handle: application/did+json, got: ")
	})
}

func TestAmbassador_callback(t *testing.T) {
	// tests based upon time based resolvement of DID documents
	signingTime := time.Unix(1628000000, 0)
	payloadHash := hash.SHA256Sum([]byte("payload"))
	ref := hash.SHA256Sum([]byte("ref"))

	newTX := func() testTransaction {
		return testTransaction{
			signingKeyID: signingKeyID,
			signingTime:  signingTime,
			ref:          ref,
			payloadHash:  payloadHash,
			payloadType:  didDocumentType,
		}
	}

	t.Run("nok - invalid payload", func(t *testing.T) {
		tx := newTX()
		ctx := newMockContext(t)

		err := ctx.ambassador.callback(tx, []byte("}"))

		assert.EqualError(t, err, "unable to unmarshal DID document from network payload: invalid character '}' looking for beginning of value")
	})

	t.Run("nok - incorrect payloadType", func(t *testing.T) {
		tx := newTX()
		tx.payloadType = ""
		am := ambassador{}
		err := am.callback(tx, []byte{})
		assert.EqualError(t, err, "could not process new DID Document: wrong payload type for this subscriber. Can handle: application/did+json, got: ")
	})

	t.Run("nok - DID document invalid according to W3C spec", func(t *testing.T) {
		tx := newTX()
		ctx := newMockContext(t)

		// Document is missing context
		id, _ := did.ParseDID("did:foo:bar")
		emptyDIDDocument := did.Document{ID: *id}
		didDocumentBytes, _ := emptyDIDDocument.MarshalJSON()

		err := ctx.ambassador.callback(tx, didDocumentBytes)

		assert.True(t, errors.Is(err, did.ErrInvalidContext))
		assert.True(t, errors.Is(err, did.ErrDIDDocumentInvalid))
	})

	t.Run("nok - verificationMethod without publicKeyJwk", func(t *testing.T) {
		tx := newTX()
		ctx := newMockContext(t)
		payload := `{
  "@context": ["https://www.w3.org/ns/did/v1"],
  "id": "did:nuts:Fx8kamg7Bom4gyEzmJc9t9QmWTkCwSxu3mrp3CbkehR",
  "verificationMethod": [{
    "id": "did:nuts:Fx8kamg7Bom4gyEzmJc9t9QmWTkCwSxu3mrp3CbkehR#0",
    "type": "JsonWebKey2020",
    "controller": "did:nuts:Fx8kamg7Bom4gyEzmJc9t9QmWTkCwSxu3mrp3CbkehR"
  }],
  "assertionMethod": ["did:nuts:Fx8kamg7Bom4gyEzmJc9t9QmWTkCwSxu3mrp3CbkehR#0"]
}`

		err := ctx.ambassador.callback(tx, []byte(payload))

		assert.EqualError(t, err, "callback could not process new DID Document, DID Document integrity check failed: invalid verificationMethod: missing publicKeyJwk")
	})
}

func TestAmbassador_handleCreateDIDDocument(t *testing.T) {
	// tests based upon time based resolvement of DID documents
	signingTime := time.Unix(1628000000, 0)
	payloadHash := hash.SHA256Sum([]byte("payload"))
	ref := hash.SHA256Sum([]byte("ref"))

	newCreateTX := func(signingKey jwk.Key) testTransaction {
		return testTransaction{
			signingKey:  signingKey,
			signingTime: signingTime,
			ref:         ref,
			payloadHash: payloadHash,
			payloadType: didDocumentType,
		}
	}

	newTX := func() testTransaction {
		return testTransaction{
			signingKeyID: signingKeyID,
			signingTime:  signingTime,
			ref:          ref,
			payloadHash:  payloadHash,
			payloadType:  didDocumentType,
		}
	}

	t.Run("create ok", func(t *testing.T) {
		didDocument, signingKey, err := newDidDoc()
		require.NoError(t, err)

		tx := newCreateTX(signingKey)

		t.Run("a new document", func(t *testing.T) {
			ctx := newMockContext(t)
			ctx.didStore.EXPECT().Add(didDocument, toStoreTX(tx)).Return(nil)

			err = ctx.ambassador.handleCreateDIDDocument(tx, didDocument)

			assert.NoError(t, err)
		})
	})

	t.Run("create failed", func(t *testing.T) {
		ctx := newMockContext(t)
		didDocument, signingKey, err := newDidDoc()
		require.NoError(t, err)

		tx := newCreateTX(signingKey)

		ctx.didStore.EXPECT().Add(didDocument, toStoreTX(tx)).Return(errors.New("b00m!"))

		err = ctx.ambassador.handleCreateDIDDocument(tx, didDocument)

		assert.EqualError(t, err, "unable to register DID document: b00m!")
	})

	t.Run("create nok - fails when DID does not matches signing key", func(t *testing.T) {
		ctx := newMockContext(t)
		pair, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		signingKey, _ := jwk.New(pair.PublicKey)
		_ = signingKey.Set(jwk.KeyIDKey, "kid123")
		tx := newTX()
		tx.signingKeyID = ""
		tx.signingKey = signingKey

		doc, _, _ := newDidDoc()

		err := ctx.ambassador.handleCreateDIDDocument(tx, doc)

		assert.Equal(t, ErrThumbprintMismatch, err)
	})
}

func TestAmbassador_handleUpdateDIDDocument(t *testing.T) {
	// tests based upon time based resolvement of DID documents
	signingTime := time.Unix(1628000000, 0)
	createdAt := signingTime.Add(-10 * time.Hour * 24)
	payloadHash := hash.SHA256Sum([]byte("payload"))
	ref := hash.SHA256Sum([]byte("ref"))

	newTX := func() testTransaction {
		return testTransaction{
			signingKeyID: signingKeyID,
			signingTime:  signingTime,
			ref:          ref,
			payloadHash:  payloadHash,
			payloadType:  didDocumentType,
		}
	}

	t.Run("update ok - with a deactivated document", func(t *testing.T) {
		ctx := newMockContext(t)

		didDocument, signingKey, err := newDidDoc()
		require.NoError(t, err)

		didDocPayload, _ := json.Marshal(didDocument)
		payloadHash := hash.SHA256Sum(didDocPayload)

		storedDocument := did.Document{}
		_ = json.Unmarshal(didDocPayload, &storedDocument)

		deactivatedDocument := didservice.CreateDocument()
		deactivatedDocument.ID = storedDocument.ID

		t.Run("deactivation", func(t *testing.T) {
			tx := newTX()
			tx.signingKeyID = didDocument.CapabilityInvocation[0].ID.String()
			tx.payloadHash = payloadHash

			currentPayloadHash := hash.SHA256Sum([]byte("currentPayloadHash"))

			// This is the metadata of the current version of the document which will be returned by the resolver
			currentMetadata := &types.DocumentMetadata{
				Created: createdAt,
				Updated: nil,
				Hash:    currentPayloadHash,
			}

			var pKey crypto2.PublicKey
			_ = signingKey.Raw(&pKey)

			ctx.didStore.EXPECT().Resolve(didDocument.ID, &types.ResolveMetadata{AllowDeactivated: true}).Return(&storedDocument, currentMetadata, nil)
			ctx.resolver.EXPECT().ResolveControllers(storedDocument, &types.ResolveMetadata{ResolveTime: &tx.signingTime}).Return([]did.Document{storedDocument}, nil)
			ctx.keyStore.EXPECT().ResolvePublicKey(storedDocument.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
			ctx.didStore.EXPECT().Add(deactivatedDocument, toStoreTX(tx))

			err = ctx.ambassador.handleUpdateDIDDocument(tx, deactivatedDocument)

			assert.NoError(t, err)
		})
	})

	t.Run("update ok - where the document is not the controller", func(t *testing.T) {
		ctx := newMockContext(t)

		controllerDoc, signingKey, _ := newDidDoc()
		didDocument, _, _ := newDidDocWithOptions(types.DIDCreationOptions{Controllers: []did.DID{controllerDoc.ID}})

		didDocPayload, _ := json.Marshal(didDocument)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = controllerDoc.CapabilityInvocation[0].ID.String()
		tx.payloadHash = payloadHash

		expectedDocument := did.Document{}
		_ = json.Unmarshal(didDocPayload, &expectedDocument)

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &types.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    hash.SHA256Sum([]byte("currentPayloadHash")),
		}

		var pKey crypto2.PublicKey
		_ = signingKey.Raw(&pKey)

		ctx.didStore.EXPECT().Resolve(didDocument.ID, &types.ResolveMetadata{AllowDeactivated: true}).Return(&expectedDocument, currentMetadata, nil)
		ctx.resolver.EXPECT().ResolveControllers(expectedDocument, &types.ResolveMetadata{ResolveTime: &tx.signingTime}).Return([]did.Document{controllerDoc}, nil)
		ctx.keyStore.EXPECT().ResolvePublicKey(controllerDoc.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(expectedDocument, toStoreTX(tx))

		err := ctx.ambassador.handleUpdateDIDDocument(tx, expectedDocument)
		assert.NoError(t, err)
	})

	t.Run("update ok - update with a new capabilityInvocation key", func(t *testing.T) {
		ctx := newMockContext(t)

		currentDoc, signingKey, _ := newDidDoc()
		newDoc := did.Document{Context: []ssi.URI{did.DIDContextV1URI()}, ID: currentDoc.ID}
		newCapInv, _ := didservice.CreateNewVerificationMethodForDID(audit.TestContext(), currentDoc.ID, &mockKeyCreator{})
		newDoc.AddCapabilityInvocation(newCapInv)

		didDocPayload, _ := json.Marshal(newDoc)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = currentDoc.CapabilityInvocation[0].ID.String()
		tx.payloadHash = payloadHash
		prev := hash.RandomHash()
		tx.prevs = []hash.SHA256Hash{prev}

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &types.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    hash.SHA256Sum([]byte("currentPayloadHash")),
		}

		var pKey crypto2.PublicKey
		_ = signingKey.Raw(&pKey)

		ctx.didStore.EXPECT().Resolve(currentDoc.ID, &types.ResolveMetadata{AllowDeactivated: true, SourceTransaction: &prev}).Return(&currentDoc, currentMetadata, nil)
		ctx.resolver.EXPECT().ResolveControllers(currentDoc, &types.ResolveMetadata{SourceTransaction: &prev}).Return([]did.Document{currentDoc}, nil)
		ctx.keyStore.EXPECT().ResolvePublicKey(currentDoc.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(newDoc, toStoreTX(tx))

		err := ctx.ambassador.handleUpdateDIDDocument(tx, newDoc)
		assert.NoError(t, err)
	})

	t.Run("update ok - using 2nd prev for document resolution", func(t *testing.T) {
		ctx := newMockContext(t)

		currentDoc, signingKey, _ := newDidDoc()
		newDoc := did.Document{Context: []ssi.URI{did.DIDContextV1URI()}, ID: currentDoc.ID}
		newCapInv, _ := didservice.CreateNewVerificationMethodForDID(audit.TestContext(), currentDoc.ID, &mockKeyCreator{})
		newDoc.AddCapabilityInvocation(newCapInv)

		didDocPayload, _ := json.Marshal(newDoc)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = currentDoc.CapabilityInvocation[0].ID.String()
		tx.payloadHash = payloadHash
		prev := hash.RandomHash()
		tx.prevs = []hash.SHA256Hash{hash.RandomHash(), prev}

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &types.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    hash.SHA256Sum([]byte("currentPayloadHash")),
		}

		var pKey crypto2.PublicKey
		_ = signingKey.Raw(&pKey)

		gomock.InOrder(
			ctx.didStore.EXPECT().Resolve(currentDoc.ID, gomock.Any()).Return(nil, nil, types.ErrNotFound),
			ctx.didStore.EXPECT().Resolve(currentDoc.ID, &types.ResolveMetadata{AllowDeactivated: true, SourceTransaction: &prev}).Return(&currentDoc, currentMetadata, nil),
		)
		gomock.InOrder(
			ctx.resolver.EXPECT().ResolveControllers(currentDoc, gomock.Any()).Return(nil, types.ErrNotFound),
			ctx.resolver.EXPECT().ResolveControllers(currentDoc, &types.ResolveMetadata{SourceTransaction: &prev}).Return([]did.Document{currentDoc}, nil),
		)
		ctx.keyStore.EXPECT().ResolvePublicKey(currentDoc.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(newDoc, toStoreTX(tx))

		err := ctx.ambassador.handleUpdateDIDDocument(tx, newDoc)
		assert.NoError(t, err)
	})

	t.Run("ok - update of document which is controlled by another DID document", func(t *testing.T) {
		// setup mocks:
		ctx := newMockContext(t)

		// Create a fresh DID Document
		didDocument, _, err := newDidDoc()
		require.NoError(t, err)

		// Create the DID docs controller
		didDocumentController, controllerSigningKey, err := newDidDoc()
		require.NoError(t, err)

		var pKey crypto2.PublicKey
		_ = controllerSigningKey.Raw(&pKey)

		// set the didDocument`s controller to the controller
		didDocument.Controller = []did.DID{didDocumentController.ID}

		// remove any CapabilityInvocation methods from the DID document
		didDocument.CapabilityInvocation = nil

		didDocPayload, _ := json.Marshal(didDocument)
		didDocControllerPayload, _ := json.Marshal(didDocumentController)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = didDocumentController.CapabilityInvocation[0].ID.String()
		tx.payloadHash = payloadHash

		// Convert back into a fresh doc because that will set the references correct
		expectedDocument := did.Document{}
		_ = json.Unmarshal(didDocPayload, &expectedDocument)

		// Convert back into a fresh doc because that will set the references correct
		expectedController := did.Document{}
		_ = json.Unmarshal(didDocControllerPayload, &expectedController)

		currentPayloadHash := hash.SHA256Sum([]byte("currentPayloadHash"))

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &types.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    currentPayloadHash,
		}

		ctx.didStore.EXPECT().Resolve(didDocument.ID, &types.ResolveMetadata{AllowDeactivated: true}).Return(&expectedDocument, currentMetadata, nil)
		ctx.resolver.EXPECT().ResolveControllers(expectedDocument, &types.ResolveMetadata{ResolveTime: &tx.signingTime}).Return([]did.Document{didDocumentController}, nil)
		ctx.keyStore.EXPECT().ResolvePublicKey(didDocumentController.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(expectedDocument, toStoreTX(tx))

		err = ctx.ambassador.handleUpdateDIDDocument(tx, expectedDocument)
		assert.NoError(t, err)
	})

	t.Run("nok - update of document which is controlled by another DID document which does not have the capabilityInvocation key", func(t *testing.T) {
		// This test checks if the correct authentication method is used for validating the updated DID document.
		// It uses a DID document with a controller but uses a different key, the one of the DID document itself in this case.

		// setup mocks:
		ctx := newMockContext(t)

		// Create a fresh DID Document
		didDocument, documentSigningKey, err := newDidDoc()
		require.NoError(t, err)

		// Create the DID docs controller
		didDocumentController, _, err := newDidDoc()
		require.NoError(t, err)

		// We still use the document signing key, not the one from the controller
		var pKey crypto2.PublicKey
		_ = documentSigningKey.Raw(&pKey)

		// set the didDocument`s controller to the controller
		didDocument.Controller = []did.DID{didDocumentController.ID}

		keyID := didDocument.CapabilityInvocation[0].ID.String()

		// remove any CapabilityInvocation methods from the DID document
		didDocument.CapabilityInvocation = nil

		didDocPayload, _ := json.Marshal(didDocument)
		didDocControllerPayload, _ := json.Marshal(didDocumentController)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = keyID
		tx.payloadHash = payloadHash

		// Convert back into a fresh doc because that will set the references correct
		expectedDocument := did.Document{}
		_ = json.Unmarshal(didDocPayload, &expectedDocument)

		// Convert back into a fresh doc because that will set the references correct
		expectedController := did.Document{}
		_ = json.Unmarshal(didDocControllerPayload, &expectedController)

		currentPayloadHash := hash.SHA256Sum([]byte("currentPayloadHash"))

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &types.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    currentPayloadHash,
		}

		ctx.didStore.EXPECT().Resolve(didDocument.ID, &types.ResolveMetadata{AllowDeactivated: true}).Return(&expectedDocument, currentMetadata, nil)
		ctx.resolver.EXPECT().ResolveControllers(expectedDocument, &types.ResolveMetadata{ResolveTime: &tx.signingTime}).Return([]did.Document{didDocumentController}, nil)
		ctx.keyStore.EXPECT().ResolvePublicKey(keyID, gomock.Any()).Return(pKey, nil)

		err = ctx.ambassador.handleUpdateDIDDocument(tx, didDocument)
		assert.EqualError(t, err, "network document not signed by one of its controllers")
	})
}

func Test_sortHashes(t *testing.T) {
	h0 := hash.SHA256Hash{}
	h1 := hash.SHA256Hash{1}
	h2 := hash.SHA256Hash{2}
	input := []hash.SHA256Hash{h2, h0, h1}
	sortHashes(input)
	assert.Equal(t, []hash.SHA256Hash{h0, h1, h2}, input)
}

func Test_handleUpdateDIDDocument(t *testing.T) {
	t.Run("error - unable to resolve controllers", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		didStoreMock := didstore.NewMockStore(ctrl)
		keyStoreMock := types.NewMockKeyResolver(ctrl)
		docResolverMock := types.NewMockDocResolver(ctrl)

		am := ambassador{
			didStore:    didStoreMock,
			keyResolver: keyStoreMock,
			docResolver: docResolverMock,
		}

		didDocument, _, _ := newDidDoc()
		tx := testTransaction{signingTime: time.Now()}

		didStoreMock.EXPECT().Resolve(didDocument.ID, &types.ResolveMetadata{AllowDeactivated: true}).Return(&didDocument, &types.DocumentMetadata{}, nil)
		docResolverMock.EXPECT().ResolveControllers(didDocument, &types.ResolveMetadata{ResolveTime: &tx.signingTime}).Return(nil, errors.New("failed"))

		err := am.handleUpdateDIDDocument(&tx, didDocument)
		assert.EqualError(t, err, "unable to resolve DID document's controllers: failed")
	})
}

func Test_checkTransactionIntegrity(t *testing.T) {
	signingTime := time.Now()
	pair, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signingKey, _ := jwk.New(pair.PublicKey)
	_ = signingKey.Set(jwk.KeyIDKey, "kid123")
	payloadHash := hash.SHA256Sum([]byte("payload"))
	ref := hash.SHA256Sum([]byte("ref"))

	tests := []struct {
		name      string
		args      dag.Transaction
		wantedErr error
	}{
		{"ok - valid create document",
			testTransaction{
				signingKeyID: "",
				signingTime:  signingTime,
				signingKey:   signingKey,
				ref:          ref,
				payloadHash:  payloadHash,
				payloadType:  didDocumentType,
			},
			nil,
		},
		{"ok - valid update document",
			testTransaction{
				signingKeyID: "kid123",
				signingTime:  signingTime,
				ref:          ref,
				payloadHash:  payloadHash,
				payloadType:  didDocumentType,
			},
			nil,
		},
		{"nok - payload rejects invalid payload type",
			testTransaction{
				signingKeyID: "",
				signingTime:  signingTime,
				ref:          ref,
				payloadHash:  payloadHash,
				payloadType:  "application/xml",
			},
			errors.New("wrong payload type for this subscriber. Can handle: application/did+json, got: application/xml"),
		},
		{"nok - missing payload hash",
			testTransaction{
				signingKeyID: "",
				signingTime:  signingTime,
				ref:          ref,
				payloadType:  didDocumentType,
			},
			errors.New("payloadHash must be provided"),
		},
		{"nok - missing signingTime",
			testTransaction{
				signingKeyID: "",
				signingKey:   signingKey,
				ref:          ref,
				payloadHash:  payloadHash,
				payloadType:  didDocumentType,
			},
			errors.New("signingTime must be set"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := checkTransactionIntegrity(tt.args); err != nil || tt.wantedErr != nil {
				if err == nil {
					if tt.wantedErr != nil {
						t.Error("expected an error, got nothing")

					}
				} else {
					if tt.wantedErr == nil {

						t.Errorf("unexpected error: %v", err)
					} else {
						if tt.wantedErr.Error() != err.Error() {
							t.Errorf("wrong error\ngot:  %v\nwant: %v", err, tt.wantedErr)
						}
					}
				}
			}
		})
	}
}

func Test_missingTransactions(t *testing.T) {
	h1 := hash.SHA256Sum([]byte("hash1"))
	h2 := hash.SHA256Sum([]byte("hash2"))
	h3 := hash.SHA256Sum([]byte("hash3"))

	t.Run("non-conflicted updated as expected", func(t *testing.T) {
		current := []hash.SHA256Hash{h1}
		incoming := []hash.SHA256Hash{h1, h2}

		diff := missingTransactions(current, incoming)

		assert.Empty(t, diff)
	})

	t.Run("non-conflicted updated without ref", func(t *testing.T) {
		current := []hash.SHA256Hash{h1}
		incoming := []hash.SHA256Hash{h2}

		diff := missingTransactions(current, incoming)

		assert.Len(t, diff, 1)
		assert.Equal(t, current, diff)
	})

	t.Run("conflicted resolved", func(t *testing.T) {
		current := []hash.SHA256Hash{h1, h2}
		incoming := []hash.SHA256Hash{h1, h2, h3}

		diff := missingTransactions(current, incoming)

		assert.Empty(t, diff)
	})
}

func Test_uniqueTransactions(t *testing.T) {
	h1 := hash.SHA256Sum([]byte("hash1"))
	h2 := hash.SHA256Sum([]byte("hash2"))

	t.Run("ok - empty list", func(t *testing.T) {
		current := []hash.SHA256Hash{}

		unique := uniqueTransactions(current, h1)

		assert.Len(t, unique, 1)
	})

	t.Run("ok - no overlap", func(t *testing.T) {
		current := []hash.SHA256Hash{h2}

		unique := uniqueTransactions(current, h1)

		assert.Len(t, unique, 2)
	})

	t.Run("ok - duplicates", func(t *testing.T) {
		current := []hash.SHA256Hash{h1, h2}

		unique := uniqueTransactions(current, h1)

		assert.Len(t, unique, 2)
	})
}

func newDidDocWithOptions(opts types.DIDCreationOptions) (did.Document, jwk.Key, error) {
	kc := &mockKeyCreator{}
	docCreator := didservice.Creator{KeyStore: kc}
	didDocument, key, err := docCreator.Create(audit.TestContext(), opts)
	signingKey, _ := jwk.New(key.Public())
	thumbStr, _ := crypto.Thumbprint(signingKey)
	didStr := fmt.Sprintf("did:nuts:%s", thumbStr)
	id, _ := did.ParseDID(didStr)
	didDocument.ID = *id
	if err != nil {
		return did.Document{}, nil, err
	}
	serviceID := didDocument.ID
	serviceID.Fragment = "1234"
	didDocument.Service = []did.Service{
		{
			ID:              serviceID.URI(),
			Type:            "test",
			ServiceEndpoint: "https://nuts.nl",
		},
	}
	return *didDocument, signingKey, nil
}

func newDidDoc() (did.Document, jwk.Key, error) {
	return newDidDocWithOptions(didservice.DefaultCreationOptions())
}

type mockContext struct {
	ctrl         *gomock.Controller
	didStore     *didstore.MockStore
	keyStore     *types.MockKeyResolver
	resolver     *types.MockDocResolver
	eventManager *events.MockEvent
	network      *network.MockTransactions
	ambassador   ambassador
}

func newMockContext(t *testing.T) mockContext {
	ctrl := gomock.NewController(t)
	didStoreMock := didstore.NewMockStore(ctrl)
	keyStoreMock := types.NewMockKeyResolver(ctrl)
	resolverMock := types.NewMockDocResolver(ctrl)
	eventManager := events.NewMockEvent(ctrl)
	networkMock := network.NewMockTransactions(ctrl)
	am := ambassador{
		didStore:      didStoreMock,
		docResolver:   resolverMock,
		keyResolver:   keyStoreMock,
		eventManager:  eventManager,
		networkClient: networkMock,
	}

	return mockContext{
		ctrl:         ctrl,
		didStore:     didStoreMock,
		keyStore:     keyStoreMock,
		resolver:     resolverMock,
		ambassador:   am,
		eventManager: eventManager,
		network:      networkMock,
	}
}

func toStoreTX(transaction dag.Transaction) didstore.Transaction {
	return didstore.Transaction{
		Clock:       transaction.Clock(),
		PayloadHash: transaction.PayloadHash(),
		Previous:    transaction.Previous(),
		Ref:         transaction.Ref(),
		SigningTime: transaction.SigningTime(),
	}
}

func TestAmbassador_findKeyByThumbprint(t *testing.T) {
	t.Run("verificationMethod without publicKeyJwk is skipped", func(t *testing.T) {
		didDocument, signingKey, err := newDidDoc()
		require.NoError(t, err)
		thumbprint, err := signingKey.Thumbprint(thumbprintAlg)
		require.NoError(t, err)
		withoutKey := *didDocument.VerificationMethod[0]
		withoutKey.PublicKeyJwk = nil
		relationships := []did.VerificationRelationship{
			{VerificationMethod: &withoutKey},
			{VerificationMethod: didDocument.VerificationMethod[0]},
		}

		key, err := ambassador{}.findKeyByThumbprint(thumbprint, relationships)

		require.NoError(t, err)
		require.NotNil(t, key)
	})
}
