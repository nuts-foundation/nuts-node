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

package didsubject

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nuts-foundation/nuts-node/v6/audit"
	"github.com/nuts-foundation/nuts-node/v6/storage/orm"
	"github.com/nuts-foundation/nuts-node/v6/vdr/resolver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDocumentCache(t *testing.T) {
	loads := 0
	load := func() (*orm.DidDocument, error) {
		loads++
		return &orm.DidDocument{Version: loads}, nil
	}
	t.Run("nil caches nothing", func(t *testing.T) {
		loads = 0
		var cache *DocumentCache
		cache.Clear()
		_, _ = cache.get("a", load)
		_, _ = cache.get("a", load)
		assert.Equal(t, 2, loads)
	})
	t.Run("caches per DID until it expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			loads = 0
			cache := NewDocumentCache()
			_, _ = cache.get("a", load)
			doc, err := cache.get("a", load)
			require.NoError(t, err)
			assert.Equal(t, 1, doc.Version)
			doc, _ = cache.get("b", load)
			assert.Equal(t, 2, doc.Version)
			time.Sleep(documentCacheTTL)
			doc, _ = cache.get("a", load)
			assert.Equal(t, 3, doc.Version)
		})
	})
	t.Run("errors are not cached", func(t *testing.T) {
		loads = 0
		cache := NewDocumentCache()
		_, err := cache.get("a", func() (*orm.DidDocument, error) { return nil, errors.New("failed") })
		assert.EqualError(t, err, "failed")
		_, err = cache.get("a", load)
		assert.NoError(t, err)
	})
	t.Run("document that was changed while loading is not cached", func(t *testing.T) {
		loads = 0
		cache := NewDocumentCache()
		_, err := cache.get("a", func() (*orm.DidDocument, error) {
			cache.Clear()
			return load()
		})
		require.NoError(t, err)
		doc, _ := cache.get("a", load)
		assert.Equal(t, 2, doc.Version)
	})
}

func TestDocumentCache_clearedByManager(t *testing.T) {
	db := testDB(t)
	cache := NewDocumentCache()
	manager := SqlManager{DB: db, DocumentCache: cache, MethodManagers: map[string]MethodManager{
		// a document without keys is considered to be deactivated
		"example": testMethod{document: &orm.DidDocument{
			DID:                 orm.DID{ID: alice.String()},
			VerificationMethods: []orm.VerificationMethod{{ID: "#1", KeyTypes: 31, Data: []byte("{}")}},
		}},
	}}
	didResolver := Resolver{DB: db, Cache: cache}
	documents, subject, err := manager.Create(audit.TestContext(), DefaultCreationOptions())
	require.NoError(t, err)
	id := documents[0].ID
	_, _, err = didResolver.Resolve(id, nil)
	require.NoError(t, err)

	require.NoError(t, manager.Deactivate(audit.TestContext(), subject))

	_, _, err = didResolver.Resolve(id, nil)
	assert.ErrorIs(t, err, resolver.ErrDeactivated)
}
