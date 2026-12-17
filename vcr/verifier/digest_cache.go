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

package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"sync"

	"github.com/nuts-foundation/nuts-node/v6/vcr/signature/proof"
)

// maxCachedDigests is the number of most recently added digests that is guaranteed to be in the cache.
// An entry is small (2 SHA-256 digests and a key), so the cache stays well below 1 MB.
const maxCachedDigests = 2048

type digestCacheKey [sha256.Size]byte

// newDigestCacheKey derives the key from the complete signed document, including its proof.
// Any change to the document or proof leads to a different key.
func newDigestCacheKey(document proof.SignedDocument) (digestCacheKey, error) {
	data, err := json.Marshal(document)
	if err != nil {
		return digestCacheKey{}, err
	}
	return sha256.Sum256(data), nil
}

// digestCache remembers the digests of canonicalized JSON-LD documents, since canonicalization is by far the most expensive
// part of verifying a JSON-LD proof. It does not remember the outcome of the verification: the signature, key, validity and
// revocation status must still be checked every time.
// Digests depend on the JSON-LD contexts, which don't change during the lifetime of the node: the document loader caches them indefinitely.
//
// It's bounded by using 2 generations: when the current generation is full, it replaces the previous generation.
// A nil digestCache is valid and caches nothing.
type digestCache struct {
	mux      sync.Mutex
	size     int
	current  map[digestCacheKey][]byte
	previous map[digestCacheKey][]byte
}

func newDigestCache(size int) *digestCache {
	return &digestCache{size: size, current: make(map[digestCacheKey][]byte)}
}

func (c *digestCache) get(key digestCacheKey) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	if digest, ok := c.current[key]; ok {
		return digest, true
	}
	digest, ok := c.previous[key]
	if ok {
		// still in use, keep it when the previous generation is dropped
		c.add(key, digest)
	}
	return digest, ok
}

func (c *digestCache) put(key digestCacheKey, digest []byte) {
	if c == nil {
		return
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	c.add(key, digest)
}

func (c *digestCache) add(key digestCacheKey, digest []byte) {
	if len(c.current) >= c.size {
		c.previous = c.current
		c.current = make(map[digestCacheKey][]byte)
	}
	c.current[key] = digest
}
