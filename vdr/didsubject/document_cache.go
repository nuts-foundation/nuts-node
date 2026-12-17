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
	"sync"
	"time"

	"github.com/nuts-foundation/nuts-node/v6/storage/orm"
)

// documentCacheTTL is how long a DID document is cached. It's short, because in a clustered setup
// other nodes don't know about a changed DID document until it expires from their cache.
const documentCacheTTL = time.Second

// maxCachedDocuments limits the number of cached documents. The cache is emptied when it's reached.
const maxCachedDocuments = 10000

// DocumentCache caches the latest version of DID documents that are managed by this node, to avoid querying the database
// multiple times while handling a request. It must be cleared when a document changes.
// A nil DocumentCache is valid and caches nothing.
type DocumentCache struct {
	mux        sync.RWMutex
	generation uint64
	entries    map[string]cachedDocument
}

type cachedDocument struct {
	document orm.DidDocument
	expires  time.Time
}

// NewDocumentCache creates an empty DocumentCache.
func NewDocumentCache() *DocumentCache {
	return &DocumentCache{entries: make(map[string]cachedDocument)}
}

// Clear removes all documents, including those that are being loaded from the database at this moment.
func (c *DocumentCache) Clear() {
	if c == nil {
		return
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	c.generation++
	clear(c.entries)
}

// get returns the cached document, or loads and caches it. Errors are not cached.
func (c *DocumentCache) get(id string, load func() (*orm.DidDocument, error)) (*orm.DidDocument, error) {
	if c == nil {
		return load()
	}
	c.mux.RLock()
	entry, ok := c.entries[id]
	generation := c.generation
	c.mux.RUnlock()
	if ok && time.Now().Before(entry.expires) {
		return &entry.document, nil
	}

	// the document can't be older than this moment
	expires := time.Now().Add(documentCacheTTL)
	document, err := load()
	if err != nil {
		return nil, err
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	// don't cache if a document changed in the meantime, since this could be the old version
	if generation == c.generation {
		if len(c.entries) >= maxCachedDocuments {
			clear(c.entries)
		}
		c.entries[id] = cachedDocument{document: *document, expires: expires}
	}
	return document, nil
}
