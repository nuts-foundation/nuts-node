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

package didnuts

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/nats-io/nats.go"
	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/nuts-node/v6/audit"
	nutsCrypto "github.com/nuts-foundation/nuts-node/v6/crypto"
	"github.com/nuts-foundation/nuts-node/v6/crypto/dpop"
	"github.com/nuts-foundation/nuts-node/v6/crypto/hash"
	"github.com/nuts-foundation/nuts-node/v6/events"
	"github.com/nuts-foundation/nuts-node/v6/network"
	"github.com/nuts-foundation/nuts-node/v6/network/dag"
	"github.com/nuts-foundation/nuts-node/v6/storage/orm"
	"github.com/nuts-foundation/nuts-node/v6/vdr/didnuts/didstore"
	"github.com/nuts-foundation/nuts-node/v6/vdr/resolver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// mockKeyStore creates a single new key
type mockKeyStore struct {
	keyReference *orm.KeyReference
	privateKey   *ecdsa.PrivateKey
}

// New creates a new valid key with the correct KID
func (m *mockKeyStore) New(_ context.Context, nf nutsCrypto.KIDNamingFunc, _ orm.DIDKeyFlags) (*orm.KeyReference, crypto.PublicKey, error) {
	if m.privateKey == nil {
		m.privateKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

		kid, _ := nf(m.privateKey.PublicKey)
		m.keyReference = &orm.KeyReference{
			KID:     kid,
			KeyName: uuid.NewString(),
			Version: uuid.NewString(),
		}
	}
	return m.keyReference, m.privateKey.Public(), nil
}

func (m *mockKeyStore) Link(_ context.Context, _ string, _ string, _ string) error {
	return nil
}

func (m *mockKeyStore) Decrypt(ctx context.Context, kid string, ciphertext []byte) ([]byte, error) {
	panic("not implemented")
}

func (m *mockKeyStore) EncryptJWE(ctx context.Context, payload []byte, headers map[string]interface{}, publicKey interface{}) (string, error) {
	panic("not implemented")
}

func (m *mockKeyStore) DecryptJWE(ctx context.Context, message string) (body []byte, headers map[string]interface{}, err error) {
	panic("not implemented")
}

func (m *mockKeyStore) Exists(ctx context.Context, kid string) (bool, error) {
	panic("not implemented")
}

func (m *mockKeyStore) Resolve(ctx context.Context, kid string) (crypto.PublicKey, error) {
	return m.privateKey.Public(), nil
}

func (m *mockKeyStore) List(ctx context.Context) []string {
	panic("not implemented")
}

func (m *mockKeyStore) SignJWT(ctx context.Context, claims map[string]interface{}, headers map[string]interface{}, kid string) (string, error) {
	panic("not implemented")
}

func (m *mockKeyStore) SignJWS(ctx context.Context, payload []byte, headers map[string]interface{}, kid string, detached bool) (string, error) {
	panic("not implemented")
}

func (m *mockKeyStore) SignDPoP(ctx context.Context, token dpop.DPoP, kid string) (string, error) {
	panic("not implemented")
}

func (m *mockKeyStore) Delete(ctx context.Context, kid string) error {
	panic("not implemented")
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
	panic("not implemented")
}

func (s testTransaction) Previous() []hash.SHA256Hash {
	return s.prevs
}

func (s testTransaction) Version() dag.Version {
	panic("not implemented")
}

func (s testTransaction) MarshalJSON() ([]byte, error) {
	panic("not implemented")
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
		_, err = js.Publish(events.ReprocessStream+"."+DIDDocumentType, data)
		require.NoError(t, err)
	}

	t.Run("transaction is read from the local DAG, not from the event", func(t *testing.T) {
		ctx := newMockContext(t)
		eventTX := dag.CreateTestTransactionWithJWK(1)
		didDocument, signingKey := newDidDoc(t)
		didDocumentBytes, _ := json.Marshal(didDocument)
		localTX := testTransaction{
			signingKey:  signingKey,
			signingTime: time.Now(),
			ref:         eventTX.Ref(),
			payloadHash: hash.SHA256Sum(didDocumentBytes),
			payloadType: DIDDocumentType,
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
		didDocument, _ := newDidDoc(t)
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
			payloadType:  DIDDocumentType,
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
			payloadType:  DIDDocumentType,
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
		didDocumentBytes, _ := json.Marshal(emptyDIDDocument)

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
  "assertionMethod": ["#0"]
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
			payloadType: DIDDocumentType,
		}
	}

	newTX := func() testTransaction {
		return testTransaction{
			signingKeyID: signingKeyID,
			signingTime:  signingTime,
			ref:          ref,
			payloadHash:  payloadHash,
			payloadType:  DIDDocumentType,
		}
	}

	t.Run("create ok", func(t *testing.T) {
		didDocument, signingKey := newDidDoc(t)

		tx := newCreateTX(signingKey)

		t.Run("a new document", func(t *testing.T) {
			ctx := newMockContext(t)
			ctx.didStore.EXPECT().Add(didDocument, toStoreTX(tx)).Return(nil)

			err := ctx.ambassador.handleCreateDIDDocument(tx, didDocument)

			assert.NoError(t, err)
		})
	})

	t.Run("create failed", func(t *testing.T) {
		ctx := newMockContext(t)
		didDocument, signingKey := newDidDoc(t)

		tx := newCreateTX(signingKey)

		ctx.didStore.EXPECT().Add(didDocument, toStoreTX(tx)).Return(errors.New("b00m!"))

		err := ctx.ambassador.handleCreateDIDDocument(tx, didDocument)

		assert.EqualError(t, err, "unable to register DID document: b00m!")
	})

	t.Run("create nok - fails when DID does not matches signing key", func(t *testing.T) {
		ctx := newMockContext(t)
		pair, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		signingKey, _ := jwk.Import(pair.PublicKey)
		_ = signingKey.Set(jwk.KeyIDKey, "kid123")
		tx := newTX()
		tx.signingKeyID = ""
		tx.signingKey = signingKey

		doc, _ := newDidDoc(t)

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
			payloadType:  DIDDocumentType,
		}
	}

	t.Run("update ok - with a deactivated document", func(t *testing.T) {
		ctx := newMockContext(t)

		didDocument, signingKey := newDidDoc(t)

		didDocPayload, _ := json.Marshal(didDocument)
		payloadHash := hash.SHA256Sum(didDocPayload)

		storedDocument := did.Document{}
		_ = json.Unmarshal(didDocPayload, &storedDocument)

		deactivatedDocument := CreateDocument()
		deactivatedDocument.ID = storedDocument.ID

		t.Run("deactivation", func(t *testing.T) {
			tx := newTX()
			tx.signingKeyID = didDocument.CapabilityInvocation[0].ID.String()
			tx.payloadHash = payloadHash

			currentPayloadHash := hash.SHA256Sum([]byte("currentPayloadHash"))

			// This is the metadata of the current version of the document which will be returned by the resolver
			currentMetadata := &resolver.DocumentMetadata{
				Created: createdAt,
				Updated: nil,
				Hash:    currentPayloadHash,
			}

			var pKey crypto.PublicKey
			_ = jwk.Export(signingKey, &pKey)

			ctx.didStore.EXPECT().Resolve(didDocument.ID, &resolver.ResolveMetadata{AllowDeactivated: true}).Return(&storedDocument, currentMetadata, nil)
			ctx.keyResolver.EXPECT().ResolvePublicKey(storedDocument.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
			ctx.didStore.EXPECT().Add(deactivatedDocument, toStoreTX(tx))

			err := ctx.ambassador.handleUpdateDIDDocument(tx, deactivatedDocument)

			assert.NoError(t, err)
		})
	})

	t.Run("update ok - update with a new capabilityInvocation key", func(t *testing.T) {
		ctx := newMockContext(t)

		currentDoc, signingKey := newDidDoc(t)
		newDoc := did.Document{Context: []interface{}{did.DIDContextV1URI()}, ID: currentDoc.ID}
		newCapInv, _ := CreateNewVerificationMethodForDID(audit.TestContext(), currentDoc.ID, &mockKeyStore{}, orm.AssertionKeyUsage())
		newDoc.AddCapabilityInvocation(newCapInv)

		didDocPayload, _ := json.Marshal(newDoc)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = currentDoc.CapabilityInvocation[0].ID.String()
		tx.payloadHash = payloadHash
		prev := hash.RandomHash()
		tx.prevs = []hash.SHA256Hash{prev}

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &resolver.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    hash.SHA256Sum([]byte("currentPayloadHash")),
		}

		var pKey crypto.PublicKey
		_ = jwk.Export(signingKey, &pKey)

		ctx.didStore.EXPECT().Resolve(currentDoc.ID, &resolver.ResolveMetadata{AllowDeactivated: true, SourceTransaction: &prev}).Return(&currentDoc, currentMetadata, nil)
		ctx.keyResolver.EXPECT().ResolvePublicKey(currentDoc.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(newDoc, toStoreTX(tx))

		err := ctx.ambassador.handleUpdateDIDDocument(tx, newDoc)
		assert.NoError(t, err)
	})

	t.Run("update ok - using 2nd prev for document resolution", func(t *testing.T) {
		ctx := newMockContext(t)

		currentDoc, signingKey := newDidDoc(t)
		newDoc := did.Document{Context: []interface{}{did.DIDContextV1URI()}, ID: currentDoc.ID}
		newCapInv, _ := CreateNewVerificationMethodForDID(audit.TestContext(), currentDoc.ID, &mockKeyStore{}, orm.AssertionKeyUsage())
		newDoc.AddCapabilityInvocation(newCapInv)

		didDocPayload, _ := json.Marshal(newDoc)
		payloadHash := hash.SHA256Sum(didDocPayload)

		tx := newTX()
		tx.signingKeyID = currentDoc.CapabilityInvocation[0].ID.String()
		tx.payloadHash = payloadHash
		prev := hash.RandomHash()
		tx.prevs = []hash.SHA256Hash{hash.RandomHash(), prev}

		// This is the metadata of the current version of the document which will be returned by the resolver
		currentMetadata := &resolver.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    hash.SHA256Sum([]byte("currentPayloadHash")),
		}

		var pKey crypto.PublicKey
		_ = jwk.Export(signingKey, &pKey)

		gomock.InOrder(
			ctx.didStore.EXPECT().Resolve(currentDoc.ID, gomock.Any()).Return(nil, nil, resolver.ErrNotFound),
			ctx.didStore.EXPECT().Resolve(currentDoc.ID, &resolver.ResolveMetadata{AllowDeactivated: true, SourceTransaction: &prev}).Return(&currentDoc, currentMetadata, nil),
		)
		ctx.keyResolver.EXPECT().ResolvePublicKey(currentDoc.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(newDoc, toStoreTX(tx))

		err := ctx.ambassador.handleUpdateDIDDocument(tx, newDoc)
		assert.NoError(t, err)
	})

	t.Run("ok - update of document which is controlled by another DID document", func(t *testing.T) {
		// setup mocks:
		ctx := newMockContext(t)

		// Create a fresh DID Document
		didDocument, _ := newDidDoc(t)

		// Create the DID docs controller
		didDocumentController, controllerSigningKey := newDidDoc(t)

		var pKey crypto.PublicKey
		_ = jwk.Export(controllerSigningKey, &pKey)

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
		currentMetadata := &resolver.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    currentPayloadHash,
		}

		ctx.didStore.EXPECT().Resolve(didDocument.ID, &resolver.ResolveMetadata{AllowDeactivated: true}).Return(&expectedDocument, currentMetadata, nil)
		ctx.didResolver.EXPECT().Resolve(didDocumentController.ID, gomock.Any()).Return(&didDocumentController, currentMetadata, nil)
		ctx.keyResolver.EXPECT().ResolvePublicKey(didDocumentController.CapabilityInvocation[0].ID.String(), gomock.Any()).Return(pKey, nil)
		ctx.didStore.EXPECT().Add(expectedDocument, toStoreTX(tx))

		err := ctx.ambassador.handleUpdateDIDDocument(tx, expectedDocument)
		assert.NoError(t, err)
	})

	t.Run("nok - update of document which is controlled by another DID document which does not have the capabilityInvocation key", func(t *testing.T) {
		// This test checks if the correct authentication method is used for validating the updated DID document.
		// It uses a DID document with a controller but uses a different key, the one of the DID document itself in this case.

		// setup mocks:
		ctx := newMockContext(t)

		// Create a fresh DID Document
		didDocument, documentSigningKey := newDidDoc(t)

		// Create the DID docs controller
		didDocumentController, _ := newDidDoc(t)

		// We still use the document signing key, not the one from the controller
		var pKey crypto.PublicKey
		_ = jwk.Export(documentSigningKey, &pKey)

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
		currentMetadata := &resolver.DocumentMetadata{
			Created: createdAt,
			Updated: nil,
			Hash:    currentPayloadHash,
		}

		ctx.didStore.EXPECT().Resolve(didDocument.ID, &resolver.ResolveMetadata{AllowDeactivated: true}).Return(&expectedDocument, currentMetadata, nil)
		ctx.didResolver.EXPECT().Resolve(didDocumentController.ID, gomock.Any()).Return(&didDocumentController, currentMetadata, nil)
		ctx.keyResolver.EXPECT().ResolvePublicKey(keyID, gomock.Any()).Return(pKey, nil)

		err := ctx.ambassador.handleUpdateDIDDocument(tx, didDocument)
		assert.EqualError(t, err, "network document not signed by one of its controllers")
	})
}

func Test_handleUpdateDIDDocument(t *testing.T) {
	t.Run("error - unable to resolve controllers", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		didStoreMock := didstore.NewMockStore(ctrl)
		keyStoreMock := resolver.NewMockNutsKeyResolver(ctrl)
		didResolver := &Resolver{Store: didStoreMock}

		am := ambassador{
			didStore:    didStoreMock,
			keyResolver: keyStoreMock,
			didResolver: didResolver,
		}

		didDocument, _ := newDidDoc(t)
		didDocumentController, _ := newDidDoc(t)
		didDocument.Controller = []did.DID{didDocumentController.ID}
		tx := testTransaction{signingTime: time.Now()}

		didStoreMock.EXPECT().Resolve(didDocument.ID, &resolver.ResolveMetadata{AllowDeactivated: true}).Return(&didDocument, &resolver.DocumentMetadata{}, nil)
		didStoreMock.EXPECT().Resolve(didDocumentController.ID, gomock.Any()).Return(nil, nil, errors.New("failed"))

		err := am.handleUpdateDIDDocument(&tx, didDocument)
		assert.EqualError(t, err, "unable to resolve DID document's controllers: unable to resolve controller ref: failed")
	})
}

func Test_checkTransactionIntegrity(t *testing.T) {
	signingTime := time.Now()
	pair, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signingKey, _ := jwk.Import(pair.PublicKey)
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
				payloadType:  DIDDocumentType,
			},
			nil,
		},
		{"ok - valid update document",
			testTransaction{
				signingKeyID: "kid123",
				signingTime:  signingTime,
				ref:          ref,
				payloadHash:  payloadHash,
				payloadType:  DIDDocumentType,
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
				payloadType:  DIDDocumentType,
			},
			errors.New("payloadHash must be provided"),
		},
		{"nok - missing signingTime",
			testTransaction{
				signingKeyID: "",
				signingKey:   signingKey,
				ref:          ref,
				payloadHash:  payloadHash,
				payloadType:  DIDDocumentType,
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

func newDidDoc(t *testing.T) (did.Document, jwk.Key) {
	kc := &mockKeyStore{}
	docCreator := Manager{keyStore: kc}
	ormDocument, err := docCreator.NewDocument(audit.TestContext(), DefaultKeyFlags())
	require.NoError(t, err)
	didDocument, err := ormDocument.ToDIDDocument()
	require.NoError(t, err)
	publicKey, err := didDocument.VerificationMethod[0].PublicKey()
	require.NoError(t, err)
	signingKey, _ := jwk.Import(publicKey)
	serviceID := did.MustParseDIDURL(didDocument.ID.String())
	serviceID.Fragment = "1234"
	didDocument.Service = []did.Service{
		{
			ID:              serviceID.URI(),
			Type:            "test",
			ServiceEndpoint: "https://nuts.nl",
		},
	}
	return didDocument, signingKey
}

func newDidDocWithStore(t *testing.T, manager *Manager) did.Document {
	ormDocument, err := manager.NewDocument(audit.TestContext(), DefaultKeyFlags())
	require.NoError(t, err)
	didDocument, err := ormDocument.ToDIDDocument()
	require.NoError(t, err)
	return didDocument
}

type mockContext struct {
	ctrl         *gomock.Controller
	didStore     *didstore.MockStore
	keyResolver  *resolver.MockNutsKeyResolver
	didResolver  *resolver.MockDIDResolver
	eventManager *events.MockEvent
	network      *network.MockTransactions
	ambassador   ambassador
}

func newMockContext(t *testing.T) mockContext {
	ctrl := gomock.NewController(t)
	storeMock := didstore.NewMockStore(ctrl)
	keyResolverMock := resolver.NewMockNutsKeyResolver(ctrl)
	resolverMock := resolver.NewMockDIDResolver(ctrl)
	eventManager := events.NewMockEvent(ctrl)
	networkMock := network.NewMockTransactions(ctrl)
	am := ambassador{
		didStore:      storeMock,
		didResolver:   resolverMock,
		keyResolver:   keyResolverMock,
		eventManager:  eventManager,
		networkClient: networkMock,
	}

	return mockContext{
		ctrl:         ctrl,
		didStore:     storeMock,
		keyResolver:  keyResolverMock,
		didResolver:  resolverMock,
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
		didDocument, signingKey := newDidDoc(t)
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
